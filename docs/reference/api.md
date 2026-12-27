# API Reference

prefixd exposes a REST API for event ingestion, mitigation management, and operational tasks.

**Base URL:** `http://localhost/v1`

> In the default Docker Compose deployment, nginx is the only published entrypoint (`http://localhost`). Port `8080` is internal to the Docker network.

> **Versioning:** All endpoints are under `/v1/`. See [API Versioning Policy](api-versioning.md) for backward compatibility guarantees and deprecation process.

## Authentication

The controller allows three seconds per PostgreSQL lookup of a session,
operator, directory grant or API token, including ingest tokens. At most
nine credential lookups hold or wait for the ten pool connections at once.
More lookups wait for a turn, then for a connection, within their three
seconds. A lookup that gets the last free connection, because other work
holds the rest, returns it without running a query and waits for another
connection. It answers `503` only if no connection is spare within its three
seconds. A waiting lookup can get a released connection before a writer that
waited less; it hands that connection back at once if the pool is still full,
so the writer goes first. A connection that other work is still returning
counts as busy. A canceled lookup can hold its connection until PostgreSQL
ends the query, within the three seconds. Other work, including session
writes and cleanup, shares the pool. This limit does not reserve a connection
for a particular writer.

A failed lookup, or a pool that stays full for the lookup's three seconds
(less if the caller's deadline is earlier), returns `503` with code
`lookup_unavailable`. A corrupt operator or
directory account row, such as an unknown role or a value that will not
decode, returns `500`. Keep the cookie:
the controller could not verify the credential. This also applies when a
route loads a session cookie in `none` or `mtls` mode. In `mtls` mode, a
leftover session whose user cannot be read has no user; the client
certificate still authenticates the request. `GET /v1/auth/me` and the
WebSocket upgrade, which need a session user, then answer `401`. The directory sign-in
browser routes still redirect on failure. A corrupt session record returns
`500`. Outside password sign-in, a session save failure after a handler ran
can still return `500`. Do not assume the handler made no changes.

Each session write has three seconds, including pool wait. Idle session
refreshes and the last-login and token-use timestamps are advisory. Each runs
only if it can take a connection without queueing and still leave one free;
otherwise it is skipped and a later request retries. A refresh that is skipped
or fails keeps the request's original response without a renewed cookie. The
timestamps get one second each. They can lag without preventing sign-in or
token use and do not prove a session was saved.

### API tokens

Detectors, automation and `prefixdctl` authenticate with a named API token in
`credentials` mode. Keep the token off the command line: curl reads the header
from a config on stdin with `-K -`, so it never appears in `ps` or shell
history.

```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
  curl -K - http://localhost/v1/mitigations
```

A token is `prefixd_` followed by 43 base64url characters. The controller stores
only its SHA-256 and shows the plaintext once, in the response that creates it.
Each token has a name, one scope and optional bindings:

| Scope | Reaches |
|-------|---------|
| `ingest` | Only `POST /v1/detectors/heartbeat`, `POST /v1/events`, `POST /v1/events/batch`, `POST /v1/signals/fastnetmon`, `POST /v1/signals/alertmanager`, `POST /v1/signals/webhook/{name}` for `auth.type: bearer` adapters and `POST /v1/signals/corroborator`. It requires a bound `source` and has no read access. Every other route refuses it with 403 before reading the request body, except `GET /v1/auth/me` and `GET /v1/ws/feed`, which answer any token with 401, and public routes, which need no credential. |
| `operator` | Every route whose [minimum role](#route-access) is Viewer or Operator, except session-only routes ([preferences](#notification-preferences) and identity management) |
| `admin` | Every route whose [minimum role](#route-access) is Viewer, Operator or Admin, except session-only routes: [token management](#api-token-management), operator create/delete and password changes, [directory accounts](#directory-accounts-admin-session-only) and [notification preferences](#notification-preferences) |

- **Name.** `^[a-z0-9][a-z0-9-]{0,57}$`, unique across every token ever
  created, revoked ones included. Operator and admin tokens act as
  `token:<name>`: that is the audit actor, `acknowledged_by` and the safelist's
  `added_by`.
- **POP.** A token with a `pop` authenticates only on controllers whose `pop`
  matches, and gets `403` naming the bound POP elsewhere. A null `pop` works on
  every POP that shares the database.
- **Expiry.** `expires_at` is optional; tokens do not expire by default.
- **Last used.** The active controller records `last_used_at` at most once a
  minute per token. A standby records nothing. The stamp is advisory: one
  runs per token at a time, and it runs only if it can get a connection
  without queueing and still leave one free, so `last_used_at` can lag under
  load. The next due
  request stamps it.

Only `Authorization: Bearer` (the scheme is case-insensitive) is a token
credential, and it replaces the session:

- The `Cookie` header of a Bearer request is removed before the session is
  loaded, so an invalid token gets 401 even beside a valid session cookie, and
  a stale cookie cannot replace the token lookup with a session-store failure.
  Token authentication still needs a current database read; a database outage
  returns 503 with or without the cookie.
- Other schemes, such as `Basic` added by a proxy in front of the dashboard,
  are not token credentials; the session applies.
- More than one `Authorization` header with a Bearer among them is refused
  with 401. A token therefore cannot pass through a proxy that adds its own
  `Authorization: Basic` header; terminate that proxy's authentication without
  forwarding the header, or reach the API without the proxy. For the same
  reason `prefixdctl` refuses a token together with `user:password` in
  `--api`, which it would send as Basic auth.
- HMAC webhook adapters ignore `Authorization`; the signature is their
  credential.
- `GET /v1/auth/me` and `GET /v1/ws/feed` stay session-only: the cookie of a token
  request is removed, so they answer any token with 401. `POST /v1/auth/logout`
  has no session to end and returns `200`; the public sign-in routes ignore a
  token.

| Status | Token failure |
|--------|---------------|
| 401 | Unknown, malformed, revoked or expired; the error names `revoked` or `expired` |
| 403 | Bound to another POP, a scope the route does not accept, or an identity or preferences route, which need a signed-in session |
| 503 | The token store could not be read (`credential store unavailable; retry`) |

Error bodies and logs never carry the token or its hash; a revoked or expired
token is logged at warn level with its name.

### Session Cookie

For dashboard access, authenticate via login:

```bash
# Login
curl -X POST http://localhost/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "secret"}' \
  -c cookies.txt

# Use session, saving the refreshed cookie
curl -b cookies.txt -c cookies.txt http://localhost/v1/mitigations
```

A password session ends after 7 days without a request, or 30 days after its
sign-in, whichever comes first. A signed-in request extends it, at most once an
hour, and that response carries a new session `Set-Cookie` with the same name
and attributes and a `Max-Age` of the time left. A token request, or a request
that a session does not authenticate, extends nothing. A directory session ends
at its grant deadline and is never extended.

### Auth Modes

Configure in `prefixd.yaml`:

```yaml
http:
  auth:
    mode: credentials  # credentials, mtls or none
```

| Mode | Description |
|------|-------------|
| `credentials` | Username/password login with session cookies, and API tokens |
| `mtls` | Direct API clients only. Every verified certificate acts as Admin on role-checked routes; tokens are not consulted. Session-only routes answer `403`, and `GET /v1/auth/me` and the WebSocket feed need a session |
| `none` | No authentication (development only); every request acts as an anonymous Admin on role-checked routes. Session-only routes answer `403` and `GET /v1/auth/me` answers `401`; the WebSocket feed needs no session. Credentials are ignored |

Use `credentials` for dashboard access. The dashboard server makes a separate
API request, so prefixd does not receive the browser's client certificate.
A certificate alone does not sign a user in to `/v1/auth/me` or the WebSocket
feed.

The `bearer` mode and its shared token were removed in 0.28.0; see
[Source-bound ingest tokens](../how-to/upgrading.md#source-bound-ingest-tokens).

### Route access

Sessions act with their account role. An `operator` or `admin` token acts with
that role, and `mtls` and `none` act as Admin. "Viewer", "Operator" and
"Admin" below mean that role or higher. Session-only rows need a cookie;
tokens, `mtls` and `none` are refused. `POST /v1/auth/login`,
`GET /v1/auth/oidc/login` and `GET /v1/auth/oidc/callback` need no credential.

| Route | Method | Minimum access |
|-------|--------|----------------|
| `/v1/health`, `/v1/ready`, `/metrics`, `/openapi.json` | GET | Public |
| `/v1/auth/logout` | POST | Any caller; session optional (`200` without one) |
| `/v1/auth/me` | GET | Signed-in session, any role |
| `/v1/ws/feed` | GET | Signed-in session in `credentials` and `mtls`; no session in `none` |
| `/v1/preferences` | GET, PUT | Viewer session only |
| `/v1/tokens`, `/v1/tokens/{name}/rotate`, `/v1/tokens/{name}/revoke` | GET, POST | Admin session only |
| `/v1/sso-accounts`, `/v1/sso-accounts/{id}` | GET, DELETE | Admin session only |
| `/v1/operators` | POST | Admin session only |
| `/v1/operators/{id}` | DELETE | Admin session only |
| `/v1/operators/{id}/password` | PUT | Viewer session for the account itself; Admin session for another account |
| `/v1/operators` | GET | Admin |
| `/v1/config/reload`, `/v1/config/playbooks`, `/v1/config/alerting`, `/v1/config/alerting/test`, `/v1/config/correlation` | POST, PUT | Admin |
| `/v1/safelist` | POST | Admin |
| `/v1/safelist/{prefix}` | DELETE | Admin |
| `/v1/automation/pause`, `/v1/automation/resume` | POST | Admin |
| `/v1/scrubbers/{profile}/arm`, `/v1/diversions`, `/v1/diversions/preview`, `/v1/vpn/diversions`, `/v1/vpn/diversions/preview`, `/v1/diversions/{id}/withdraw` | POST | Admin |
| `/v1/vpn/source-rules` | POST | Admin |
| `/v1/signals/corroborator/cache` | GET | Admin |
| `/v1/mitigations`, `/v1/vpn/mitigations` | POST | Operator; `action: "blackhole"` needs Admin |
| `/v1/mitigations/{id}/upstreams` | POST | Admin |
| `/v1/mitigations/preview`, `/v1/mitigations/{id}/extend`, `/v1/mitigations/{id}/withdraw`, `/v1/mitigations/withdraw`, `/v1/mitigations/acknowledge`, `/v1/vpn/mitigations/preview`, `/v1/vpn/source-rules/preview`, `/v1/events/preview` | POST | Operator |
| `/v1/audit` | GET | Operator |
| `/v1/events`, `/v1/events/{id}`, `/v1/events/rates`, `/v1/mitigations`, `/v1/mitigations/{id}`, `/v1/automation`, `/v1/automation/review`, `/v1/safelist`, `/v1/config/settings`, `/v1/config/inventory`, `/v1/config/playbooks`, `/v1/config/alerting`, `/v1/config/correlation`, `/v1/playbooks/observations`, `/v1/playbooks/observations/rules`, `/v1/stats`, `/v1/stats/timeseries`, `/v1/ip/{ip}/history`, `/v1/pops`, `/v1/reports/incident`, `/v1/reports/outgoing`, `/v1/signal-groups`, `/v1/signal-groups/{id}`, `/v1/signals/corroborator/activity`, `/v1/speaker/routes`, `/v1/scrubbers`, `/v1/diversions`, `/v1/diversions/{id}`, `/v1/health/detail`, `/v1/health/peers`, `/v1/doctor` | GET | Viewer |
| `/v1/detectors/heartbeat` | POST | Ingest token bound to a watched source only, in credentials mode |
| `/v1/events`, `/v1/events/batch`, `/v1/signals/fastnetmon`, `/v1/signals/alertmanager`, `/v1/signals/corroborator` | POST | Ingest token bound to the route's source, or Admin; Operator and Viewer get `403` |
| `/v1/signals/webhook/{name}` | POST | HMAC adapter signature, or for `auth.type: bearer` an ingest token bound to the adapter name or Admin |

Mitigation lists and details return the pending withdrawal actor and reason only
to Operator and above. After withdrawal, the same rule protects operator text
in `reason` on lists, details and IP history. Viewers get an empty string for
operator withdrawals and for old rows with no reliable record of who withdrew
the rule. The completed request identifies automatic withdrawals; for older
rows a matching withdrawal audit entry can identify them. Detector, safelist
and expiry reasons remain visible. If the origin lookup fails, Viewers still
get the rules with withdrawn reasons hidden. The live feed sends only the mitigation ID
on withdrawal. Ingest tokens have no read role. With authentication disabled,
the anonymous principal has Admin privileges.
`GET /v1/automation` and `/v1/automation/review` return `paused_by` and
`reason` to Operator and above.

> Unless explicitly marked "Public", `/v1/*` endpoints require authentication.

## List Filters

Events, audit, mitigations and signal-group listings accept optional `start` and
`end` timestamps. Omit a bound to leave it unset. Empty or malformed supplied
values return `400` with a JSON `error`; date/status validation follows each
endpoint's existing authentication and role checks and precedes listing.

Use RFC3339 timestamps, including offsets; encode a query-string `+` as `%2B`.
Start is inclusive and end is exclusive. Equal or reversed bounds return
`400` for audit and an empty page for the other lists.

Mitigation status lists accept exact case-sensitive tokens separated by commas;
duplicates are accepted. Every component must be nonempty and known, without
surrounding whitespace. Signal-group status accepts one exact value. Invalid
status filters return `400` rather than being discarded. Unknown vector and
concrete POP names still match no rows.

---

## Detector heartbeat

Send `POST /v1/detectors/heartbeat` over HTTPS outside the isolated kit.
Use `Authorization: Bearer <ingest token>` and `Content-Type: application/json`.
The token selects the [watched source](configuration.md#detector-heartbeats)
at the receiving POP. A token without a POP binding works at any POP.
Cookies and adapter signatures do not count.

Send `{}` for liveness. On a traffic watch send `{"traffic_age_seconds":null}`
until a counter advances, then send whole seconds since the last increase
on the sender's monotonic clock, for example `{"traffic_age_seconds":12}`.
Neither null nor omission refreshes traffic evidence. Without a traffic watch
omit the field. A replay counts again. Drop missed sends rather than queueing
old beats. Stagger senders and bound each attempt to two seconds.

| Status | Meaning |
| --- | --- |
| `204` | Empty response. Receipt recorded in memory. |
| `400` | Invalid object, duplicate or unknown key (including source, POP or timestamp), age outside unsigned 64-bit whole seconds, or traffic field on a liveness-only watch |
| `401` | Missing, ambiguous, malformed, unknown, revoked or expired bearer token |
| `403` | Wrong auth mode, non-ingest token (including Admin), wrong POP or unwatched source |
| `408` | Body read exceeded 30 seconds |
| `413` | More than 1024 bytes including whitespace, also for streamed bodies |
| `415` | Missing or wrong media type |
| `429` | [Rate limit](#rate-limiting) reached |
| `503` | Standby, lost ownership, watch reset, or token store unavailable or slower than one second |

The controller checks the global rate and common request limits first, then
ownership, mode, credential and watch before reading the body. A well-formed
token costs one indexed lookup. The usual best-effort `last_used_at` update
can run even on a refused request. No receipt needs a database write.
Heartbeats never create events, signal groups or rules. Attack reports
never refresh a watch. A missing heartbeat opens an
[operational incident](../how-to/alerting.md#when-a-detector-goes-silent).

## Events

### Source binding

Every ingest route (`POST /v1/events`, `POST /v1/events/batch`, every
`/v1/signals/*` adapter and `POST /v1/signals/corroborator`) grants the
request one source, and stores the event or signal under it
([ADR 034](../adr/034-source-bound-api-tokens.md)):

| Credential | Source granted |
|------------|----------------|
| Ingest token | Only the source it is bound to |
| Admin session, admin token, mTLS client, `none` mode | Any source the request claims |
| HMAC webhook adapter signature | The adapter's name |
| Operator session or operator token, Viewer | None: 403 |

A request claiming a source its credential is not bound to gets `403`, for
example `forbidden: source "fastnetmon" is not bound to this credential (bound
to "radware")`, and writes no event, mitigation or audit row. The error echoes
no other request field. Each route's claimed source is the body `source` for
`/v1/events`, each batch item and the corroborator; `fastnetmon` for a host
alert on `/v1/signals/fastnetmon` and `fastnetmon-hostgroup` for any other
`alert_scope`; `alertmanager`; and the adapter name on
`/v1/signals/webhook/{name}`. The blackhole and prefix allowlists, correlation
weights, `min_sources`, corroborating mode and the detector unban all read the
granted source. Refusals count in
`prefixd_events_rejected_total{reason="source_not_bound"}`, labeled with the
bound source (`unbound` for an Operator), never the claimed one.

Audit rows for what an ingest request does name the credential: `token:<name>`
for an ingest token and `webhook:<adapter>` for an HMAC adapter, as actor type
`detector`, with the source in `details.source`. An Admin's claim is recorded
as that Admin, actor type `operator`.

### Preview an attack event

`POST /v1/events/preview` explains one sample ban against the playbooks
loaded at this POP, or against a draft you haven't saved. **Policy and current
checks only. Ingest checks again.**
It doesn't save an event, refresh a session, stamp a token or call the speaker.
An Operator or Admin session or token can preview. Viewer sessions and ingest
tokens can't. As elsewhere, `mtls` trusts a verified client as Admin and `none`
grants anonymous Admin access.

```json
{
  "event": {
    "source": "sample",
    "victim_ip": "203.0.113.10",
    "vector": "udp_flood",
    "top_dst_ports": [53, 123],
    "bps": 5000000
  },
  "policy": {"kind": "loaded"}
}
```

Supply `source`, `victim_ip` and `vector`. Optional fields are `pps`, `bps`,
`direction`, `outgoing_pps`, `outgoing_bps`,
`confidence`, `top_src_ports` and `top_dst_ports`, with the same
[refused values](#refused-values) as a ban. Omit unknown measurements: zero is a measured
value. Send at most 256 ports combined, including at most 64 source ports.
Use a host or a canonical prefix. Don't send an event ID, action, timestamp,
raw payload, scope or inventory overrides.
For an [outgoing-only ban](#outgoing-reports), `policy.status` is
`outgoing_only` and there are no candidate rules, including in a draft.

`policy` names the playbooks to test:

| `policy` | Tests |
|----------|-------|
| `{"kind": "loaded"}` | The playbooks this controller is running |
| `{"kind": "draft", "playbooks": [...]}` | The list you send, in order, instead of the loaded one. Each entry has the same shape as in [`PUT /v1/config/playbooks`](#update-playbooks) |

A draft goes through the same content checks as that `PUT`, including the
guardrail settings and what the speaker supports. A draft the `PUT` would refuse
gets `400` with the same `details.errors`; it returns no `warnings`. It needs no
`revision`, and it is not saved, audited or kept. A draft with missing, null or empty `playbooks` is an
error: the preview never falls back to the loaded playbooks. Only an Admin can
save, but an Operator can test a draft.

A `200` response is a report, even when the sample fails a check. It names
the POP, mode and read start. `policy.kind` says whether the `loaded` or the
`draft` playbooks were tested. `playbooks_version` is a content hash of that
list. It is not a configuration `revision`, so a `PUT` can't use it.

- `inventory` reports `owned` with customer and optional service, `unowned`
  for a host or `prefix_conflict` when one owner can't be established.
- `policy.status` is `not_reached`, `no_match`, `refused` or `selected`.
  Each entry in `attempts` lists the vector, fallback reason and playbooks in
  file order. `failed` gives the first unmet condition. `selected` wins;
  a later match is `shadowed` by that one-based position, and other later
  entries are `not_reached`. A second attempt explains an amplification
  fallback. `rules` gives the first step's matches and actions in admission
  order, rates, TTLs and unban holds. Selection indices start at zero.
- `port_zero_reported` is `true` when Port 0 was reported (fragments or
  unknown ports) and the preview rules match destination ports, which cannot
  cover non-first fragments. It is
  omitted when false. The same optional flag appears on each `observed` entry.
- `omitted_dst_ports` and `disallowed_dst_ports` list the sample's destination
  ports that no rule covers. `omitted_dst_ports` holds allowed ports over the
  [limit of eight](#destination-ports-and-splitting).
  `disallowed_dst_ports` holds, sorted and without repeats, the ports that the
  service's [allowed ports](configuration.md#allowed-ports) for the protocol
  leave out. `disallowed_protocol` names that protocol, `udp` or `tcp`, and is
  null when the list is empty. The list is empty when the step doesn't use the reported destination
  ports, as with a `rules` step or a blackhole. If no reported port is allowed,
  the sample is `refused` with the code `no_allowed_ports`. Ingest refuses such a
  ban with `422` too, and never makes a rule for all ports instead.
- Each rule has a `check` of `passed` or `refused`, with the reason in its
  `code`. These configuration checks are for new rules. If the rule already
  exists, ingest may still extend it even when the check is `refused`. Ingest
  admits host rules one by one, so some can pass while others are refused. One
  refused rule of a prefix event refuses them all.
- `policy.code` says why the whole sample was refused or matched nothing
  before its rules were checked. Rules listed with it have a `check` of
  `not_run`. It is null when the rules have their own checks.
- `correlation_enabled` and the selected playbook's effective `thresholds`
  describe configuration, not corroboration. If `corroborating_only` is true,
  that source can't submit a ban, even with correlation disabled.
- `policy.observed` has one entry for each
  [observing playbook](configuration.md#observe-a-playbook-before-enforcing-it)
  that would answer the sample if it alone were switched to enforce, with its
  `status`, `code`, `thresholds`, `rules` and `omitted_dst_ports`. These
  playbooks never appear as the selected one, and `attempts` shows them as
  `observing`. A `status` of `too_large` means its rules would take the whole
  answer past 256, so they are left out. The real result always comes first.
- `not_checked` lists quotas, safelist, pause, existing and pending rules,
  diversions, correlation group, detector credentials, adapter mapping,
  duplicates, speaker and router. The sample source doesn't grant permission to
  ingest.

Invalid input, more than 256 playbooks or real rules, or a report
over 1 MiB returns `400`. `details.errors` names the field and problem, not the
value; malformed JSON gives a position in `details.reason`. A body that isn't
`application/json` returns `415`. A request over 1 MiB returns `413`. Authentication
and permission failures return `401` and `403`. Two previews can run at once;
a third or a rate-limited request gets `429` with `Retry-After` in seconds.
Standby, lost ownership, an unavailable snapshot or a five-second timeout
returns `503`.

### Ingest Attack Event

```http
POST /v1/events
Authorization: Bearer <token>
Content-Type: application/json
```

**Request:**

```json
{
  "timestamp": "2026-02-18T10:30:00Z",
  "source": "fastnetmon",
  "victim_ip": "203.0.113.10",
  "vector": "udp_flood",
  "bps": 1200000000,
  "pps": 800000,
  "confidence": 0.95,
  "top_dst_ports": [53, 123],
  "action": "ban"
}
```

**Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `timestamp` | datetime | yes | Event timestamp (ISO 8601) |
| `source` | string | yes | Detector source, for example `fastnetmon`; it must be the source the credential is bound to (see [source binding](#source-binding)) |
| `victim_ip` | string | yes | IPv4 or IPv6 address under attack, or a canonical CIDR for an opted-in detector prefix event. Stored in canonical form: IPv6 lowercase and zero-compressed, an IPv4-mapped IPv6 host as its IPv4 address. An IPv4-mapped prefix returns 400 |
| `vector` | string | yes | Attack type: `udp_flood`, `syn_flood`, `ack_flood`, `icmp_flood`, `udp_amplification`, `unknown` |
| `bps` | integer | no | Incoming bits per second, zero or more. See [refused values](#refused-values) |
| `pps` | integer | no | Incoming packets per second, zero or more |
| `direction` | string | no | `incoming` or `outgoing`, on bans and unbans |
| `outgoing_pps` | integer | no | Outgoing packets per second, zero or more |
| `outgoing_bps` | integer | no | Outgoing bits per second, zero or more |
| `confidence` | float | no | Finite 0.0–1.0 inclusive, or null; invalid values return 400. Missing or null counts as 0.0. With the shipped settings, a first ban without it returns `awaiting_corroboration` with a `reason` and null `mitigation_id` |
| `top_dst_ports` | array | no | Destination ports in detector priority order. The event keeps the list as sent. `0` reports fragments or unknown ports, never a rule port. See [destination ports and splitting](#destination-ports-and-splitting) for service filtering, limits and omissions |
| `top_src_ports` | array | no | UDP source ports, ranked by descending share by the detector; at most 64, otherwise 400. Used by `udp_amplification` playbooks |
| `action` | string | no | `"ban"` (default) or `"unban"` |
| `event_id` | string | no | Use one ID per attack: if only the end was stored, reusing its ID for the same source, POP and destination within 24 hours suppresses the new ban. A ban's ID deduplicates retries per source. A repeated unban ID on the same POP reuses its original targets. An empty or whitespace-only ID counts as none, so every delivery is new; other IDs are stored as sent, without trimming |
| `raw_details` | JSON | no | Detector payload for forensics; `_prefixd` is reserved |

#### Outgoing reports

Single events, batches and preview accept `incoming` and `outgoing` in
any letter case. Other values, including nonstrings, mean no direction.
A negative or noninteger `outgoing_pps` or `outgoing_bps` counts as missing.
These fields alone never cause a ban or unban to be rejected.

Single and batch bans use the same test. Only an explicit `outgoing` ban
with both incoming rates strictly below a tenth of their outgoing counterparts
returns `202` with status `outgoing_only`, both rate pairs in `reason` and
no mitigation. Missing measurements, a zero outgoing rate or only one zero
incoming rate leave the ordinary policy in effect. Two measured incoming
zeros qualify if both outgoing rates are positive. A pause takes precedence.
The skipped report creates no group, confirms no other report and extends
nothing. A matching observing playbook records `not_evaluated` with event
outcome `outgoing_only`. After the database confirms the insert, prefixd
sends an `event.outgoing_only` warning, including in dry-run. A lost reply
can leave a stored event without a warning.
See [FastNetMon](../how-to/detectors/fastnetmon.md#outgoing-reports).

The database keeps both outgoing rates of such a report in `events.sent_pps` and
`events.sent_bps`, also when a pause or another outcome took precedence. Every
other report has null there, so `sent_pps IS NOT NULL` means that the address sent
an attack. Reports stored before schema 42 always have null. `events.customer_id` names the inventory customer of every ban at its
first report; a resend or a later inventory change leaves it alone. It is null for
an address outside the inventory and for bans stored before schema 42.
[`GET /v1/reports/outgoing`](#list-addresses-that-sent-attacks) lists the
addresses with these reports; event responses do not contain the columns.

An outgoing unban by address checks each selected rule separately. It
leaves the rule active if `last_event_id` names an explicitly incoming
report from the same source. If another source extended the rule, the
triggering report decides instead. A renewal while a ban waits keeps the
previous `last_event_id`. A skipped or paused report changes neither ID.
Rules that stay active still expire at their TTL.

With [`reports_end`](configuration.md#open-attacks) on for the source, an unban
with the `event_id` of an incoming ban ends that attack whatever its own
direction is, and also decides on the rules that ban created or extended.

Outgoing, undirected and pre-upgrade reports allow normal withdrawal.
An extension between selection and commit invalidates the plan. An exact
episode resolution uses the episode ID instead of direction. An incoming
or undirected unban works as before. An outgoing victim-wide unban skips
incoming observations even when the ban was refused before event storage.
An observation without a direction still uses its event's direction, if
available. Without either, the ordinary unban mark applies.

`GET /v1/events` shows the controller's `raw_details._prefixd` object with
`direction`, `outgoing_pps` and `outgoing_bps` when direction was supplied.
The controller removes any sender value at that key even without direction.
Other object members stay in place. With direction, a non-object payload
is kept under `payload` (null for absent or null). Old rows are not rewritten.

#### Refused values

Every ingest route applies these checks before it stores anything, and
[event preview](#preview-an-attack-event) applies the ones for fields it
accepts. The error names the field, not the value.

| Value | Ban | Unban |
|-------|-----|-------|
| Blank `source`, one over 1024 bytes, or a NUL character in it | `400` | `400` |
| Event ID over 1024 bytes, or with a NUL | `400` | `400` |
| Negative `bps` or `pps` | `400` | Stored as null |
| `confidence` outside 0–1 | `400` | Stored as null |
| More than 64 `top_src_ports` | `400` | Stored as null |
| NUL anywhere in `raw_details`, including keys | `400` | `raw_details` is stored as null |

An unban drops these bad values because none of them selects the rules it
withdraws. Its `vector` does, so that still counts. A value of the wrong JSON
type, such as `"bps": "high"`, is different: the body can't be decoded, so
`/v1/events`, the batch item and the FastNetMon adapter refuse an unban too.
Generic webhook mappings instead drop a bad or several-match time, size,
confidence or port list from an unban. PostgreSQL can't store NUL and can't index a very long event ID,
so a resend would fail the same way. A batch, Alertmanager or generic webhook
request refuses only the bad item, with code `validation_failed`, and keeps its
usual status. An adapter's event ID comes from the
[fields it maps](#retrying-after-a-connection-error). FastNetMon's `raw_details`
is the whole payload. A generic webhook's is the node that `root_path` matched
for that event, or the whole payload without a `root_path`. A NUL in a field
there that prefixd doesn't use counts too. The corroborator route refuses a blank
`source`, one over 1024 bytes, a NUL in any text field, and a `vector`,
`customer_id`, `pop`, `service_id` or `interface` over 255 bytes. A `source` with
leading or trailing spaces is accepted as sent and counts as a different source.

#### Operator text

Every write route refuses a NUL character in operator-supplied text before it
stores a row or sends a speaker change. This covers `reason` on manual and VPN
mitigation creation, lifetime extension, single and bulk withdrawal, safelist
additions, automation pause and resume, and diversion creation and withdrawal,
plus the safelist `prefix` and VPN `scope` paths. The answer is
`400 validation_failed` with
`invalid request: <field> must not contain a NUL character`; withdrawal routes
keep their `"withdrawal": "not_saved"` body. The message names the field and
never the value. NUL is checked before length limits. Usernames, token names,
token sources and POPs already use restricted character sets that exclude NUL.
Configuration files and saves refuse NUL in stored configuration text as
described under [configuration validation](configuration.md#validation).

Confidence validation includes adapter-mapped events, after their existing
confidence normalization. Generic webhook adapters
retain their configured scaling and clamping to 0–1. Rejected confidence does not consume the external event ID; corrected
retries can use the same ID. Batch ingestion keeps per-item rejection results.

### Rule renewed after a refusal

When a ban's rule is refused but the
[smaller rule that already works was renewed](configuration.md#keep-a-working-rule-after-a-refusal),
the status, `code` and `error` stay those of the refusal and `details.renewed`
names the rule:

```json
{
  "code": "destination_ports_required",
  "error": "guardrail violation: UDP/TCP detector discard requires destination ports",
  "details": {
    "renewed": {
      "mitigation_id": "550e8400-e29b-41d4-a716-446655440000",
      "action_type": "police",
      "rate_bps": 2000000,
      "expires_at": "2026-12-22T14:05:00+00:00",
      "playbook": "small"
    }
  }
}
```

`expires_at` is the rule's expiry after the renewal, and `playbook` is the one
that created it. Batch, Alertmanager and generic webhook results carry the same
`details` on the refused item, which still counts as rejected or failed. Without
a confirmed renewal the field is absent. If the database's reply to the renewal's
commit is lost, the rule's expiry may have moved: the audit entry and the stored
reason say that the renewal is unconfirmed.

An event that was stored before the refusal keeps the outcome
`guardrail_rejected`. Its `outcome_reason` ends with
`renewed <mitigation_id> instead` or `the renewal of <mitigation_id> is
unconfirmed`, and `outcome_mitigation_ids` stays empty. If
the refusal came before storage, the same event ID can be sent again and can
renew the rule again.

### Interrupted ban retries

Detector bans share one wait of up to three seconds per request, starting
at the first pending withdrawal. Reports with no pending rule proceed
without waiting. A partial `202` names the missing rules. Resending
the same ID cannot add them. If all rules are still pending, retry
`503 ban_admission_changed` with the same ID (the rejected item in a batch
`207`). Manual creation still returns `409` for a pending withdrawal.

Ban deduplication is per source and external `event_id`. An `outgoing_only`
resend on the original POP returns the original `202` without another alert.
A ban whose matching unban was already stored returns `202` with status
`attack_already_ended`, `reason: "matching unban already received"` and no
mitigation IDs. A resend gets the same answer. This includes retries of
unfinished bans with no admitted rule. The match uses a nonempty ID, source,
POP and canonical destination. The unban can precede the original ban receipt
by at most 24 hours. A retry also stops if an unban already closed that
stored attack, even with a different ID or no ID. Paused and outgoing-only
reports keep their own answers.
This applies on every ingest route, even in dry-run and with `reports_end`
off. The report creates or extends no rule and contributes to no signal group.
Alertmanager and webhook envelopes count it as processed, not failed.

Otherwise a final outcome or any durably admitted mitigation returns `409`
on resend. That response adds
`event_outcome`, containing `outcome`, `outcome_reason`, `port_coverage` and
`outcome_mitigation_ids`; these are historical local intent, not proof of
current speaker or router state.

For a ban first stored with `reports_end: true` and a nonempty ID, the
controller limits each new `police` or `discard` deadline to the earlier of
the current time plus the step TTL and first receipt plus the action's
`timers.open_attack_max_age_seconds`. This can cost a new rule the processing
time when the TTL equals the age. An existing later deadline stands.

For a recoverable retry while the source still reports ends, the controller
checks the **full** step TTL once, before writing any rule. An extension uses
the existing rule's action, even when the playbook chose a different one.
Equality fits. If any eligible rule is even one microsecond over its limit,
the whole retry gets `422 attack_age_exceeded` (`guardrail_rejected`).
After the check, each deadline stays within its limit, so processing time
can shorten the remaining TTL but cannot cause a later age refusal. Batches
and signal adapters carry the same code in the affected result. The controller
uses its wall clock, not the detector timestamp or elapsed time since restart.
PostgreSQL stores first receipt to microseconds. Keep controller clocks in sync:
a clock ahead can refuse a retry early and one behind can accept it late.
Untracked bans, blackholes and ordinary duplicates have no new age check.

A new event whose request stops after storage but before admission can resume
with the same ID on its original POP. It keeps its original UUID and payload
and rechecks current policy and guardrails. Another POP returns a scope-conflict
`409` without `event_outcome`, even after completion, and changes no saved
outcome or intent. Use different event IDs for separate intended admissions on
different POPs. A failed attempt with no admitted mitigation can retry;
a final refusal cannot. If the selected mitigation changes or starts withdrawal
while extension waits on storage, or ownership is still pending withdrawal, the
response is `503` and the unapplied event can retry after cleanup. If no rule
was admitted, the ranked error applies (the first retryable failure, else the
first server error, else the first refusal, in admission order). A server error takes precedence
over an earlier rule's permanent refusal and recovery remains possible. Once
any rule commits, a partial multi-rule admission is terminal for that ID, and
retries neither extend those rules nor create remaining ones. Unconfirmed
announcements belong to reconciliation.

Migration 026 stores the original admission POP only for new bans. The field
is internal and immutable; it is never inferred for historical rows. A historical incomplete
or failed attempt without committed mitigation IDs returns a distinct `409`
conflict: its admission outcome is unknown. Inspect the event, mitigations and
audit before authorizing any new admission with a new ID; that response has no
`event_outcome` claiming completion.

### Destination ports and splitting

A ban that returns `awaiting_corroboration` stops before rule admission.
It records the reported ports but has no `rules` or omission `warning`.

For a detector ban whose selected playbook step is an explicit destination
action (`discard` or `police`, not a multi-rule `rules` step), destination
ports are selected and split across rules:

1. For `icmp_flood`, drop every reported port. ICMP has no ports, and a rule
   with one matches nothing. The event then behaves like one without ports: the
   rule matches the protocol only, and a playbook with `require_top_ports: true`
   isn't selected. For other vectors, remove port 0 from `top_dst_ports` before
   any other step. Port 0 was
   reported (fragments or unknown ports), not a destination port. It uses no
   slot, is not filtered or reported as disallowed, and never appears in a
   rule. A report containing only 0 behaves like a report with no reported
   ports: a UDP police step matches protocol only. A selected host discard
   step without ports is refused with `destination_ports_required`; a prefix
   discard requires destination ports at selection, so `[0]` skips it and,
   without another matching playbook, no playbook is selected. When an event
   is stored, it keeps the reported list, including 0; the preview sample does
   too.
2. Intersect the remaining reported destination ports with the service's
   [allowed ports](configuration.md#allowed-ports) for the protocol. An omitted
   or empty service list leaves them unchanged. If a nonempty report has no
   allowed port, the event is refused with the existing `NoAllowedPorts`
   guardrail; missing event ports are never supplied by the service.
3. Walk the eligible ports in reported order and keep the first eight distinct
   ports. Repeats and service-denied ports do not consume a slot and are not
   listed as omitted. Eligible distinct ports after the first eight are omitted
   by policy.
4. Sort the selected ports ascending and pack them left to right into
   consecutive nonempty chunks of at most `guardrails.max_ports` (default 5).
   After intersection, a `max_ports` of 0 refuses a nonempty destination list.

At the default, ports 1–6 produce `[1, 2, 3, 4, 5]` and `[6]`. Reporting
the same set in reverse order extends both. Adding 7 extends the first rule,
creates `[6, 7]` and leaves `[6]` to expire. Only exact scopes extend.
Reordering more than eight eligible ports can change the selected set.

Each chunk is admitted on its own under the existing guardrails, quotas,
creation rate and immutable withdrawal rules. The chunk containing the earliest
reported eligible port is admitted first, then the remaining chunks by their
earliest reported member. All rules of the ban share the same five-second
database budget; a destination split has no additional per-event rule cap
beyond `ceil(8 / max_ports)` for positive caps. Every rule consumes one slot in
each active quota. Partial admission is accepted: the response is `202` when at
least one rule is created or extended. When every chunk is refused, the response
is the ranked error: the first `503`, else the first other 5xx, else the first
4xx, in admission order.

For a `police` step, the step's `rate_bps` is divided by the number of planned
destination chunks. Each chunk's share is the quotient rounded down to a rate
exactly representable by the speaker's wire encoding. If that per-rule share is
below the smallest encodable rate, 1 bit/s, admission is refused as an invalid
action (`InvalidAction`); it does not report a zero configured rate. A
chunk refused by policy or quota does not reallocate its share. Existing scopes
retain their original rate when extended. New events, or changing port lists,
can create additional rules while old rules remain live, so the combined rate
can exceed one step rate; prefixd has no cross-event rule or rate budget.

Rules do not multiply actions: an explicit destination action and a multi-rule
source-port step are alternatives, and no source × destination product is
created. Fragment rules are never split. The `udp_amplification` fallback to an
action step may split destination ports as above; source-port library groups
are unchanged.

A `202` with omitted ports includes this text in `warning`:
`destination ports omitted by policy (first 8 distinct eligible ports only): [..]`.
A new event ID with the same report omits the same ports. To cover them,
create a manual rule or send a shorter report that includes them.

For partial admission the same warning lists the ports created, extended,
refused or unconfirmed. In this warning, `unconfirmed` corresponds to the
`unknown` list below. If all chunks fail, the error response has no
`warning`. The stored `outcome_reason` includes the omissions alongside
the ranked error or partial coverage when that write succeeds.

Use `port_coverage` on the stored event rather than parsing `outcome_reason`.
For example, if the first chunk was admitted, the second refused and two
eligible ports exceeded the policy cap, the event can show:

```json
{"port_coverage": {"omitted": [10, 9], "refused": [6, 7, 8], "unknown": []}}
```

- `omitted` lists distinct eligible ports beyond the cap in detector order.
- `refused` lists ports in rejected chunks, including those marked `paused`
  when a pause interrupts a partial admission.
- `unknown` lists ports whose admission result is unknown after a server
  error. The rule may exist. Check the active mitigations before acting.
  An admitted rule with `announcement_outcome: "unconfirmed"` has no
  admission gap: the speaker did not confirm the announcement.
- `port_zero_reported` is `true` when Port 0 was reported (fragments or
  unknown ports) and the evaluated rules match destination ports, which cannot
  cover non-first fragments. It is
  omitted when false.

The three lists preserve detector order and keep only the first occurrence
of each port. Empty lists with `port_zero_reported` absent mean no recorded gaps
in the evaluated destination rules, not proof of router enforcement. The field
is `null` when coverage was not recorded. This includes older events, events
that never reached admission and events whose rules match no destination ports. A detector
can report ports even when a `rules` step or blackhole ignores them.
A retry that fails before admission replaces earlier coverage with `null`
when it updates the outcome and reason. Older controllers omit the field.
Neither `null` nor an absent field means full coverage.

Manual creation is unchanged: manual `dst_ports` above `max_ports` returns 422
and manual rules are never split. A static playbook source-port list with more
than `max_ports` distinct ports is refused at configuration load, reload or
playbook edit, not per event. Opted-in detector prefix rules use the same
destination selection and splitting while retaining prefix bounds, whole-prefix
ownership, safelist, protocol and `require_top_ports` safeguards.

Stored rules and events are not rewritten. Existing rules, including legacy
lists above the current `max_ports`, keep their original scope, rate and
withdrawal intent until withdrawn or expired.

### Detector prefix events

When `guardrails.allow_detector_prefix` is true and the event `source` appears
in `guardrails.detector_prefix_sources`, `victim_ip` may be a canonical CIDR.
The source is the one the credential is bound to (see
[source binding](#source-binding)), so the allowlist is authorization: an
Operator cannot reach it, and an ingest token reaches it only when bound to an
allowlisted source. FastNetMon hostgroup events use their own source,
`fastnetmon-hostgroup`, and `POST /v1/signals/fastnetmon` maps FastNetMon
Advanced [total-hostgroup alerts](#fastnetmon-webhook) to these events.
Host bits are rejected rather than cleared. The prefix must fit the configured
`dst_prefix_minlen`/`dst_prefix_maxlen` (the default remains host-only), belong
entirely to one inventory customer, and have no safelist overlap. A prefix
`discard` needs a protocol and destination port; a prefix `police` may match
protocol only for `udp_flood`, an owner-approved exception that rate-limits all
UDP to the prefix, legitimate DNS and QUIC included. Prefix events are matched only by
`scope: prefix` playbooks and are never converted to host rules. A
`udp_amplification` prefix event with `top_src_ports` in the reflector library
selects a `udp_amplification` prefix playbook, whose rules police the prefix,
UDP and the fixed library groups that contain those source ports
([reflection prefixes](configuration.md#reflection-prefixes)); otherwise it
uses the `udp_flood` prefix playbook. The controller's
`bgp.default_scope` still applies. A host-length CIDR (`/32`, `/128`) is a host
event and is stored as the bare address.

An ingest token bound to `fastnetmon-hostgroup` sends it, with the header
passed to curl on stdin so the token stays off the command line:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat /etc/prefixd/hostgroup.token)" |
curl -K - -X POST http://localhost/v1/events \
  -H "Content-Type: application/json" \
  -d '{
    "event_id": "fnm-hostgroup-7781",
    "timestamp": "2026-11-14T09:00:00Z",
    "source": "fastnetmon-hostgroup",
    "victim_ip": "203.0.113.0/24",
    "vector": "udp_flood",
    "pps": 4200000,
    "top_dst_ports": [53],
    "confidence": 0.9
  }'
```

Treat `400` and `422` as final: the prefix was malformed, unowned, too broad,
safelisted, over quota or not authorized. Never resend a refused prefix as a
host event. An unban names the same `source` and `victim_ip` and is not subject
to the prefix admission checks, so it still withdraws after the opt-in is
disabled or ownership, safelist or bounds change; with nothing live it returns
`202` with `status: "no_active_mitigation"`, as for a host. A re-sent prefix with a
new event ID extends the same rule. A host event for an address inside an
active prefix creates its own host rule, which takes precedence for that host
(RFC 8955 §5.1); prefixd does not reconcile the overlap.

A refusal before persistence logs a warning and increments
`prefixd_events_rejected_total{reason="guardrail"}` and
`prefixd_guardrail_rejections_total` with `reason` `DetectorPrefixNotAllowed`,
`DetectorPrefixSourceNotAllowed`, `PrefixOwnership`,
`PrefixMatchRequiresPorts`, `PrefixBlackholeNotAllowed` or the existing
guardrail reason, such as `Safelisted`, `PrefixLengthViolation` or
`QuotaExceeded`. A customer `/24` sub-allocated inside another customer's
configured aggregate has conflicting ownership and cannot be prefix-mitigated.

Automatic detector mitigation otherwise uses a canonical host destination:
`/32` for IPv4 and `/128` for IPv6. `icmp_flood` selects protocol 1 for IPv4 and 58 for IPv6 in
both event metadata and mitigation intent. TCP and UDP remain 6 and 17. Normal
prefix, port, TTL, quota and safelist checks still apply.

For UDP/TCP events without destination ports, a police playbook produces a
protocol-only match. Service `allowed_ports` never supplies missing attack
ports. A UDP/TCP detector discard without destination ports is refused with
`422` and guardrail reason `DestinationPortsRequired`, including a detector
request that would extend an existing protocol-only discard. An `unknown` ban
without destination ports is refused the same way when it would extend an
operator's discard of all traffic to the victim; that rule keeps its deadline.
A playbook with a `discard` step for `unknown` still creates such a rule from a
portless ban, and later bans extend the rule it created. Explicit
multi-rule matches retain their own selectors. See
[allowed ports](configuration.md#allowed-ports) for collateral effects and
the explicit-port intersection.

**Response (202 Accepted):**

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "external_event_id": null,
  "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
  "mitigation_ids": ["7f72a903-63d1-4a4a-a5db-0517e0a7df1d"],
  "rules": [
    {
      "outcome": "created",
      "scope_hash": "…",
      "scope": { "dst_prefix": "203.0.113.10/32" },
      "action_type": "police",
      "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
      "rate_bps": 10000000
    }
  ],
  "status": "accepted"
}
```

`mitigation_ids` lists every mitigation the request created, extended or
withdrew, or that covers it, in admission priority order; it is `[]` when there are none.
`mitigation_id` is its first entry, or `null` when the list is empty (unowned
victim, unmet corroboration, or no playbook). `rules` reports each rule a ban
evaluated, in admission priority order; it is omitted when no rule was
evaluated, for example on the unban path or with no playbook. Each entry carries
`outcome` (`created`, `extended`, `covered` or `rejected`), `scope_hash`, the canonical
`scope` (including `dst_ports` when matched), `action_type` and, unless it was
rejected, `mitigation_id`. `covered` means that a [blackhole at transit
providers](#blackhole-at-transit-providers) holds the match already and the ban
changed nothing about it. A successful `police` rule also carries the
actual `rate_bps` applied, including a divided destination-chunk share. A
rejected rule carries `reason`; an active-quota refusal also carries
`quota_type` (`customer`, `pop`, `global`, `blackhole_pop` or
`blackhole_global`). See
[destination ports and splitting](#destination-ports-and-splitting).

`warning` appears only if at least one rule was created, extended or covered. It combines
[omitted ports or partial destination coverage](#destination-ports-and-splitting)
with the count of rules affected by server errors, and the count of rules that a
[pause](#automation-pause) that began during the event refused, as applicable.
The pause notice names the pause, because nothing failed. Other quota and
guardrail refusals appear in `rules`.

Missing rules reported in a server-error notice are not created by a resend of
the same event ID; create them by hand or send a new event ID. For an event
without an `event_id`, send the event again. A rule counted in a server-error
notice may still exist, for example when only the commit acknowledgment was
lost, so check the active mitigations first. A server warning says the same. So
does the stored `outcome_reason`, if that write succeeds: it can fail with the
same database, and a controller that lost its fence does not write it.
`POST /v1/events/batch` and `POST /v1/signals/webhook/{name}` include `rules`
and `warning` on each result when present; `POST /v1/signals/alertmanager`
includes `warning` when present.

`reason` is present when `status` is `awaiting_corroboration`, and when a ban
is `extended` only because an [earned rule was renewed](configuration.md#match-criteria)
while the selected playbook waits. A `covered` ban has the reason `already covered`. It is omitted otherwise. It says which
corroboration comparisons failed for the signal group after this event was
included, with no source names, weights, group IDs or configuration values
beyond the effective minimum. The
group confidence is the weighted, time-decay-adjusted value, and the minimum is
the effective playbook override when one exists. Numbers use the shortest form
that round-trips the stored `f32`, not two-decimal rounding. When this event
sent no `confidence` (the field was missing or null), the reason adds
`confidence not sent, counts as 0.0;` before the group comparison; an explicit
`0.0` is sent and does not add that clause. For a generic webhook with a
non-numeric mapped score such as `"0.9"`, the clause reads
`mapped webhook score was unusable, counts as 0.0;` instead. Examples:

- Missing confidence: `No mitigation: confidence not sent, counts as 0.0; group confidence 0.0 is below the minimum 0.5.`
- Confidence below the minimum: `No mitigation: group confidence 0.0 is below the minimum 0.5.`
- Too few sources: `No mitigation: 1 distinct source; minimum 2.` (`sources` when the count is not one)
- Both: `No mitigation: confidence not sent, counts as 0.0; group confidence 0.0 is below the minimum 0.5; 1 distinct source; minimum 2.`

A renewal answers `extended` with one entry in `rules` and a reason that names
both playbooks, such as `playbook large is waiting for corroboration: 1 distinct
source; minimum 2. Renewed 550e8400-e29b-41d4-a716-446655440000 under playbook
small.` The larger playbook is still waiting; the rule keeps its action, rate and
`last_event_id`, so an Alertmanager resolution of the waiting alert does not
withdraw it. Destination ports that `small` omits are listed in `warning`, as
for any [split report](#destination-ports-and-splitting).

A rule that had already changed, ended or gained a pending withdrawal when
prefixd read it is not renewed, and the event answers `awaiting_corroboration`.
So does a rule that changes while prefixd reads it, such as by a bulk
acknowledgment. That answer is final for the event ID: resending it does not
renew the rule, but a new event can. If the rule changes after the reads and
before the write, or a read or write fails, the answer is `5xx` and the same
event ID can be sent again. A row deleted from
the database by hand in that interval answers `404`.

`awaiting_corroboration` records the event without creating or extending a
rule. It has no `announcement_outcome`, `error` or `warning`. The single-event
and FastNetMon routes return `202`. Batch counts it as accepted; Alertmanager
and generic webhooks count it as processed. A sibling can still cause a batch
`207` or adapter `503`.

Do not retry `awaiting_corroboration`. When prefixd saves that outcome, it
records the same `reason` as `outcome_reason`. Repeating the same source and
event ID on `/v1/events` then returns `409`. A `202` does not guarantee that
the outcome write succeeded. If it failed, prefixd can re-evaluate the ban.
Without a stable ID, a repeat counts as a new observation.

**Database limit:** all rules of one ban share five seconds of database work
under the lifecycle lock: the lookup by event ID, ownership, safelist and quota
reads, the event insert, correlation, and creating or extending the rules. The
last second is kept for the audit of a blackhole's add and for the event
outcome. Authentication, waiting for the lifecycle lock, `COMMIT` and speaker
calls are outside this limit. Audit entries for refused events and rules are
written after the lock is released and together wait at most two seconds; a
server warning reports any that were not confirmed. A timeout does not mean that
the database connection is free again: a late statement can hold it until the
server's own limit ends it.

**Retrying a ban:** a ban that fails on the database before it created or
extended a rule returns `503` on every ban route, whether the database failed or
ran out of time. Send the same event ID again. A `409` to that resend does not
prove that the victim is protected: the event may have a mitigation, for example
because only the commit acknowledgment was lost, but it may also belong to
another POP, have been refused earlier, or name a rule that was withdrawn since.
Check the active mitigations. `POST /v1/events/batch` answers `207` instead and
marks the item `rejected`; send that item again. A controller that loses its
fence also returns `503`. A stored row that cannot be decoded returns `500` from
`POST /v1/events` and `POST /v1/signals/fastnetmon`, and a resend does not help.
A failed local route read before an unleased detector blackhole returns
`503 storage_unavailable`: no rule was added, so resend the same event ID.
The native batch still returns `207`. Alertmanager and generic webhooks count
`internal_error` in `failed` but return `200` unless another item needs a retry.
Inspect failed items even on `200`; repair unreadable data before resending.
An unban whose rule or withdrawal cannot be read, an unreadable automation pause
state and an unavailable blackhole inventory keep asking for a resend: the rule is
still active, or a report could be lost, until the cause is repaired.

A sender without an `event_id` can resend after `503` too. Each attempt is a new
event, which can be stored again and counts again in correlation, but it never
creates a second rule for the same match: a rule that exists is extended. Send
an `event_id` to avoid the extra events.

#### UDP amplification

A `udp_amplification` event carries the reflected service in `top_src_ports`:

```json
{
  "timestamp": "2026-10-19T10:30:00Z",
  "source": "fastnetmon",
  "victim_ip": "203.0.113.10",
  "vector": "udp_amplification",
  "top_src_ports": [123, 389, 4444],
  "confidence": 0.9,
  "action": "ban"
}
```

A playbook step with `rules` emits one mitigation per rule
([ADR 028](../adr/028-amplification-matches.md#4-one-response-several-rules)),
linked by `triggering_event_id`. A `src_ports: from_event` rule matches the
event's ports that are in the reflector-port library
([`amplification`](configuration.md#amplification)); others, such as 4444
above, are dropped and logged. The ports are sorted and split into rules of at
most `guardrails.max_ports` ports each, so a detector that reports the same set
again extends the same rules. A changed set is a new rule; the old one runs out
its TTL. Reflection rules match UDP to the victim host with no destination
ports.

Admission starts with the chunk containing the detector's highest-ranked
source port, then fragment rules, then the remaining chunks by their highest
ranked member. Other static rules retain their relative playbook order.
`mitigation_ids` and `rules` follow this admission order. Chunk contents and
scope identities remain unchanged when detector rankings change.

If correlation leaves the signal group below its effective source count or
confidence threshold, no rule is evaluated and the response is
`awaiting_corroboration` with its `reason`, as for any other ban.

Each rule is admitted on its own: guardrails, quotas and the new-mitigation
rate apply per rule, so one rule can be created while another is rejected. The
response is `202` when at least one rule was created, extended or covered; when every
rule is refused, the response is the ranked error: the first `503`, else the
first other 5xx, else the first 4xx, in admission order. Error responses carry
no `warning`. Each rule outcome includes
`scope_hash`, the canonical `scope`, `action_type` and, on created, extended or
covered rules, `mitigation_id`; a successful `police` rule includes its actual
`rate_bps`, and a quota refusal also includes `quota_type` (`customer`, `pop`,
`global`, `blackhole_pop` or `blackhole_global`). `status` is `accepted` when any
rule was created, else `extended` when any was extended, else `covered`, and `announcement_outcome` is
`unconfirmed` when any created rule's announcement was. A `rules` step is an
alternative to an explicit destination action, so it does not create a source ×
destination product; a fallback to an action playbook may split destination
ports.

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "external_event_id": null,
  "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
  "mitigation_ids": ["7f72a903-63d1-4a4a-a5db-0517e0a7df1d"],
  "rules": [
    {
      "outcome": "created",
      "scope_hash": "81d7d997c8cc5f1281d7d997c8cc5f12",
      "scope": { "dst_prefix": "203.0.113.10/32", "protocol": 17, "dst_ports": [], "src_ports": [123, 389] },
      "action_type": "discard",
      "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d"
    },
    {
      "outcome": "rejected",
      "scope_hash": "07453c9718eff9a007453c9718eff9a0",
      "scope": { "dst_prefix": "203.0.113.10/32", "protocol": 17, "dst_ports": [], "fragment": "non_first" },
      "action_type": "police",
      "quota_type": "pop",
      "reason": "quota exceeded: pop (200/200)"
    }
  ],
  "status": "accepted"
}
```

When no reported port is in the library, or no `udp_amplification` playbook is
configured, the event is evaluated exactly as `udp_flood`: the mitigation's
vector is `udp_flood` and its reason ends with
`[udp_amplification fallback: ...]`.

An unban on this events endpoint names its victim. It withdraws every live
mitigation for that victim on the controller's POP whose triggering event came
from the granted source,
comparing the address in canonical form, so a zero-padded IPv6 unban matches a
canonically stored mitigation. Mitigations other sources created for the same
victim, and manual mitigations, are never touched. A re-ban that extended a
mitigation and an unban after a lost earlier unban both pair, and the detector
keeps no state.

- **Native Alertmanager.** Its [resolved notifications](#alertmanager-webhook)
  additionally select their firing, leaving a rule extended by a newer event
  untouched. Generic events and FastNetMon retain the victim selection here.
- **Vector.** An unban with a vector other than `unknown` withdraws only that
  vector's mitigations, so a resolved alert for one attack leaves the
  source's others; `udp_flood` and `udp_amplification` count as one family,
  since a ban may fall back from one to the other. `unknown` withdraws every
  one for the victim. FastNetMon unbans, from the bundled script and from
  `/v1/signals/fastnetmon`, always send `unknown`: FastNetMon bans and unbans a
  host, and an unban's counters can classify as another vector.
- **Creating source.** The source is the triggering event's: a source that
  only extended another source's mitigation gets `no_active_mitigation`, and
  the creator's unban withdraws it. With correlation, the triggering event is
  whichever event met the group's threshold, so only that event's source
  withdraws the mitigation by unban; the others use their own mitigations, or
  an operator withdraws it.
- **Other open attacks.** While any source has
  [`reports_end`](configuration.md#open-attacks) on, an unban keeps a rule that
  another open attack lists, also if that attack's own answer is still missing or
  `failed`. The rule is not written: it keeps its deadline, and `kept_mitigation_ids`
  names it. With nothing withdrawn or deferred the status is `rule_kept`. An
  attack whose own answer is missing or `failed` only protects rules: when it ends,
  it adds none to what the unban decides on.

  | Attacks end | Result |
  | --- | --- |
  | Both from the source that created the rule, in any order | Kept, then withdrawn or deferred |
  | The creating source last | Not touched, then withdrawn or deferred |
  | The creating source first | Kept. The other source cannot withdraw it; renewal can extend it while that attack stays open |

  For this, an unban also decides on the live rules of its own source that the
  attacks it ends created or extended, even if a later report changed them. The ban
  with the same `event_id` is one of these attacks, whatever its vector or direction was. Such a
  rule is withdrawn only if the report that changed it last has a stored end.
  Otherwise it is kept until its TTL, also when no other attack is open: a report
  without an `event_id`, or with an empty one, never gets such an end.
  An unban that ends all of them at once, as FastNetMon's does, withdraws as
  before. A pending withdrawal is always finished.
- **Partial failure.** The unban event, POP, accepted targets and their immutable
  withdrawal intents commit together before any delete. A storage read or write
  failure returns `503` and leaves no partial unban. Definitive refusals, such
  as another live owner, stay outside the accepted set.
- **Time limits.** Each unban has 13 seconds from the start of planning for
  waiting for its withdrawals, not per rule or per HTTP batch. That allows
  five seconds to queue, select and save the plan (including FastNetMon
  hostgroup lookup). Each saved operation takes the
  lifecycle lock separately. It gets five seconds of database reads and write
  preparation combined, including one second reserved for finishing, and one
  three-second speaker attempt, whether or not the waiting request still has
  time. The request stops waiting at its 13-second deadline; a running delete
  or completion COMMIT keeps the lock until it returns. Before starting
  another target, two seconds of the deadline are reserved for the event
  outcome and any refusal audit; a last delete that finishes after the
  deadline gets a short grace for that work, so the whole answer stays below
  14 seconds, under the bundled sender's 15-second timeout.
  The first failed or unconfirmed withdrawal or exhaustion of the window
  stops dispatch with `503 withdrawal_incomplete`, after storing the event
  outcome and any refusal audit. Reconciliation finishes outstanding
  operations. A permanent refusal remains the answer when every other target
  is settled. Batch and webhook responses keep their per-item results. If every
  delete completed but an intent could not be recorded (`409`, for example
  because another live mitigation owns the same rule), the answer is that
  `409`, although the others were withdrawn; the conflict needs an operator,
  and the bundled script treats it as final.
- **Resends and replays.** An unban `event_id` the source already sent on
  this POP reuses that unban's stored targets and never selects again: a
  resend after a committed `503` or a dropped request completes the original
  persisted intents, preserving their operation, actor, rule and speaker target, and a replayed unban cannot withdraw a mitigation
  a later ban created. A ban admitted before selection can be selected.
  While a withdrawal is pending, admission cannot reuse that rule. If
  reconciliation finishes first and a ban reuses the route, the old unban
  skips the settled operation. A resend that names another victim gets `409`. The
  same `event_id` on another POP is that POP's own unban. If storage rolled
  back before commit, the resend selects against current state. An active
  historical target without a saved withdrawal intent returns `409` for
  operator review; a resend never constructs a new withdrawal snapshot. An unban without an
  `event_id` selects each time. An HMAC webhook adapter's unban needs an
  event ID. A `mode: corroborating` source's unban is refused on every
  route, as its bans are, and stores nothing.

When a detector-unban hold is configured (ADR 036), an unban inside it is
**deferred** instead of withdrawing: the response status is `unban_deferred`,
`expires_at` drops to the hold deadline, and the existing TTL expiry withdraws
the rule with the detector's operation ID, actor, reason and `source`. A
second unban inside the hold keeps the first deferral and records its own
replay decision. A ban that extends the mitigation, or an operator extension
that raises its expiry, clears the deferral, keeps the rule installed and
writes an `unban_deferral_cleared` audit entry with the deferred operation ID.
An extension that changes nothing leaves the deferral in place. If another
withdrawal, such as an operator's, ends the rule while the deferral still
stands, its `withdraw` audit entry names the deferred operation in
`superseded_deferral`. The hold is off by default, so an unconfigured
deployment sees `withdrawn` as before.

Deferring an unban writes an `unban_deferred` audit entry targeting the
mitigation, with `operation_id`, `source`, `unban_event_id` and `hold_until`.
Clearing it writes `unban_deferral_cleared` targeting the mitigation, with
`operation_id`, `unban_event_id` and `cleared_by`; the entry's actor records
who cleared it.

An unban stores whether any source had `reports_end` on when it was decided. If
one did, a resend gives the same status and the same IDs, whatever happened to
the rules or to `reports_end` since, and retries only the pending deletes of that
decision. The resend must still be admitted under the settings of today: one from a
source that has become `corroborating`, for example, is refused like any other
unban. The rest of this section is about all other unbans, also those stored by
older versions.

A resend of a deferred unban answers `unban_deferred` while any of its targets
is still deferred, and `withdrawn` once none is. That includes a target that a
later ban or an operator extension has reclaimed, so `withdrawn` on a resend
can name a mitigation that is active. The mitigation's own status is
authoritative.

The unban is stored as its own event with `"action": "unban"`, even when
nothing matched, so a resend finds its empty set; the response's `event_id` is
that unban event, and `mitigation_ids` lists its targets. Kept rules are not
targets; `kept_mitigation_ids` lists them and is omitted when there are none. It
always includes the victim's live [blackhole at transit
providers](#blackhole-at-transit-providers), whatever the source and vector of the
unban, so any source that may send one can learn that this rule exists. With
nothing to withdraw or keep the answer is the definitive `"no_active_mitigation"`, which is also
the event's [outcome](#event-outcomes). The
withdrawal's audit actor is the credential, its details carry the bound
`source` whether the request or reconciliation completes it, its reason is
`Detector unban: <source>`, and it counts as
`prefixd_mitigations_withdrawn_total{reason="detector_unban"}` whoever claimed
the source. A deferral increments `prefixd_unbans_deferred_total{pop}`; the
later withdrawal still counts under `reason="detector_unban"` and never
`prefixd_mitigations_expired_total`. Only bans are deduplicated by source and
`event_id`.

When a new mitigation is needed, prefixd commits its Active desired row before
calling the speaker. A persistence failure sends no announcement. If intent
commits but the speaker call fails or times out, the response is still `202` and
includes the mitigation ID plus `"announcement_outcome": "unconfirmed"`.
The controller retains that intent for readable reconciliation and TTL/withdrawal
cleanup. This request did not receive a successful speaker reply; the rule may
already exist remotely.

For a multi-rule FlowSpec ban, the first add timeout or six seconds from the
first dispatch stops further adds for that event. Admission continues. Each
newly saved rule that prefixd skipped also has `announcement_outcome:
"unconfirmed"` in `rules`, and the response carries the same flag if any rule
is unconfirmed. Check the individual rules rather than resending the event.
The next successful reconciliation with a complete inventory can install
missing rules that are still live and safe to announce. A withdrawal can
cancel saved intent before repair. See [Interactive speaker deadline](speaker-backends.md#interactive-speaker-deadline).

`announcement_outcome` is optional and request-local. It is omitted for ordinary
success, dry-run, responses that did not create a rule, and subsequent list/detail
reads. Omission does not prove speaker acceptance or router enforcement. The
Active status, mitigation-created events and desired-intent counts describe
controller intent; announcement-success metrics require a successful local RPC.

Detector event storage still precedes mitigation preparation and correlation is
not one transaction with creation. A later preparation failure can return `500`
after consuming the external event ID; resubmitting the same source/ID can return
`409 DuplicateEvent` even though no mitigation exists. Prefixd does not delete or
replay those events automatically. This bounded creation fix does not provide
atomic detector ingestion.

Common status values:

- Ban path: `"accepted"`, `"extended"`, `"covered"`, `"accepted_no_playbook"`,
  `"accepted_no_mitigation"` or `"awaiting_corroboration"`.
  `"accepted"` means this request created at least one mitigation and
  `"extended"` means it only extended existing ones. `"covered"` means that a
  live [blackhole at transit providers](#blackhole-at-transit-providers) covers
  the victim already, and nothing about it changed; prefixd does not confirm the
  drop. `mitigation_id`,
  `mitigation_ids` and `rules` identify the local intent, which is not proof of
  speaker acceptance or router enforcement. `"accepted_no_mitigation"` means
  the victim is outside the effective inventory; `"accepted_no_playbook"` means
  policy produced no action. `"awaiting_corroboration"` means the event was
  recorded in a signal group below its effective source count or confidence
  threshold: it has `"mitigation_id": null`, `"mitigation_ids": []` and a
  `reason` naming the failed comparisons. Check the IDs and rule outcomes for
  intent, not the 2xx status alone. `"paused"` means that automatic
  mitigations were [paused](#automation-pause): the event is stored, nothing was
  created or extended, and its event ID stays used up after resume. A paused POP
  answers `"paused"` even when the event is also below its corroboration
  threshold.
- Unban path: `"withdrawn"`, `"unban_deferred"`, `"rule_kept"` or
  `"no_active_mitigation"`. One unban can treat its rules differently; the status
  is the first of `unban_deferred`, `withdrawn` and `rule_kept` that applies

When the matching playbook's step is `action: blackhole`
([blackhole steps](configuration.md#blackhole-steps)), the ban creates or
extends a blackhole through the same admission as a
[manual blackhole](#manual-blackhole), recorded with the ingest credential as
actor. An event whose granted source is not in `blackhole.detector_sources`
gets `422` before
it is stored, whether it would create or extend the blackhole. An extension is
capped at now plus `blackhole.max_ttl_seconds`. In enforced mode an unconfirmed
add reports `"announcement_outcome": "unconfirmed"` as above.

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | Invalid request body, or a VPN default scope refuses a blackhole |
| 401 | Authentication required |
| 409 | Duplicate event, or in enforced mode the rule is owned by a dry-run mitigation (when every rule is refused before admission, the event is not stored); for a blackhole, an untracked local route at the prefix; for a FlowSpec rule, another injection owner, or none, holding its match at the speaker |
| 422 | Guardrail rejection (safelist, quotas, new mitigation rate, prefix length, blackhole source allowlist, VPN scope capability and victim checks, etc.) |
| 429 | Rate limited |
| 500 | An unexpected server error, such as a stored row that cannot be decoded |
| 503 | Database or local blackhole inventory unavailable (`storage_unavailable`), admission changed (`ban_admission_changed`), controller in standby or draining, or unban incomplete. Resend the same event ID |

A refused event that was stored records its [outcome](#event-outcomes). A
guardrail or conflict refusal of a valid event, stored or not, also writes a
[`reject` audit entry](#event-refusal-audit). Duplicates, invalid requests and
a speaker target mismatch write neither.

### Batch Ingest Events

```http
POST /v1/events/batch
Authorization: Bearer <token>
Content-Type: application/json

{
  "events": [
    {
      "timestamp": "2026-01-15T14:32:00Z",
      "source": "fastnetmon",
      "victim_ip": "203.0.113.10",
      "vector": "udp_flood",
      "bps": 5000000000,
      "pps": 500000,
      "confidence": 0.95
    },
    {
      "timestamp": "2026-01-15T14:32:01Z",
      "source": "fastnetmon",
      "victim_ip": "203.0.113.11",
      "vector": "syn_flood",
      "bps": 2000000000,
      "confidence": 0.95
    }
  ]
}
```

Accepts up to 100 events in a single request. Each event is processed
sequentially through validation, deduplication, policy evaluation, event
storage, correlation and guardrails, then admission and announcement. Partial
success: if some events fail, the rest are still processed. Each result's
`status` is the event response status: `accepted`, `extended`, `covered`,
`accepted_no_mitigation`, `accepted_no_playbook`, `awaiting_corroboration`,
`attack_already_ended`, `paused`, `outgoing_only`, an unban status or `rejected`.
A result carries the same `reason` as `/v1/events`; empty `mitigation_ids` are omitted as before.

**Response (all accepted — 202):**

```json
{
  "accepted": 2,
  "rejected": 0,
  "results": [
    { "index": 0, "event_id": "550e8400-...", "status": "accepted", "mitigation_id": "660e8400-..." },
    { "index": 1, "event_id": "770e8400-...", "status": "accepted", "mitigation_id": "880e8400-..." }
  ]
}
```

**Response (partial success — 207):**

```json
{
  "accepted": 1,
  "rejected": 1,
  "results": [
    { "index": 0, "event_id": "550e8400-...", "status": "accepted", "mitigation_id": "660e8400-..." },
    { "index": 1, "event_id": "00000000-...", "status": "rejected", "code": "validation_failed", "error": "invalid prefix: destination must be an IPv4 or IPv6 address or CIDR" }
  ]
}
```

| Status | Meaning |
|--------|---------|
| 202 | All events accepted |
| 207 | At least one event was rejected, also when its ban failed on the database; that item is marked `rejected` and can be sent again |
| 400 | Empty batch or exceeds 100 event limit |
| 401 | Authentication required |

Rejected batch items include `code` beside `error`. Rejected entries in an
item's `rules` list include `code` beside `reason`; they have no `error` field.
A malformed item uses `invalid_body`, and its `error` names the JSON path and
the decode category, such as ``missing field `victim_ip` `` or
`bps: invalid type or value`, without the submitted value. An invalid field
uses `validation_failed`; admission failures carry the same cause as
`POST /v1/events`. Item codes in batch, signal and bulk envelopes carry no HTTP
status of their own: the item code identifies the cause, and the aggregate
status stays `200`, `202`, `207` or `503` as documented for each route.

A result whose event created, extended or was covered by several rules also lists them in
`mitigation_ids` (omitted when empty). An `awaiting_corroboration` item counts
in `accepted` because the event was recorded, not because a rule was created.
It has a `reason` but no rules. Batch and generic webhook results use the
[same rule fields, order and warnings as a single event](#ingest-attack-event).
Alertmanager per-alert results carry no `rules` field.

A result whose intent committed but whose announcement is unconfirmed includes
`announcement_outcome: "unconfirmed"` and its mitigation ID. It counts as accepted,
not rejected, and does not receive an `error` field. The same additive outcome is
preserved by Alertmanager and generic webhook result wrappers.

### List Events

```http
GET /v1/events
Authorization: Bearer <token>
```

**Query Parameters:**

| Param | Type | Description |
|-------|------|-------------|
| `q` | string | Literal case-insensitive substring of IP or event UUID; at most 256 UTF-8 bytes without NUL. Empty matches all rows. |
| `source` | string | Exact case-sensitive source, 1–256 UTF-8 bytes without NUL; omit for all sources. `All` and `all` are literal identifiers. |
| `vector` | string | Exact case-sensitive vector, 1–256 UTF-8 bytes without NUL; omit for all vectors. |
| `outcome` | string | Comma-separated exact [outcomes](#event-outcomes); every token must be valid and nonempty. `not_recorded` matches events without a recorded outcome. Omit for every outcome. |
| `attack` | string | Only [open attacks](#open-attacks) of this POP with one of these comma-separated coverages: `all`, `some`, `none`, `unknown`; every token must be valid and nonempty. `none,unknown` lists the attacks without a certain rule. |
| `mitigation_id` | UUID | Only bans whose `outcome_mitigation_ids` contains this rule. Unbans, duplicates and refused bans never match. That includes a refused ban that renewed this rule as the earned smaller one: only its `outcome_reason` names the rule, as `renewed <id> instead`. An unknown UUID returns an empty list. |
| `limit` | integer | Max results (default 100, max 1000) |
| `cursor` | string | Opaque `e1` continuation from the previous `next_cursor` (maximum 128 bytes) |
| `start` | string | RFC3339 start (inclusive); see [list filters](#list-filters) |
| `end` | string | RFC3339 end (exclusive); see [list filters](#list-filters) |

Results order by `(ingested_at, event_id)` descending, including tied timestamps.
Copy `next_cursor` unchanged with the same filters; omit `cursor` to start a fresh
listing. Malformed, oversized, wrong-endpoint and superseded timestamp-only
cursors return `400` with a JSON `error`. Restart from the first page to obtain a
current event cursor. Filters apply before pagination. Undecodable eligible stored rows
cause `500`, including the lookahead row used for
`has_more`. Response fields are unchanged; terminal pages have `next_cursor: null`.

Search and exact filters combine before pagination; `%`, `_` and `\` in `q`
are ordinary characters, not wildcard syntax. Invalid filters return `400`,
including a value of `mitigation_id` that is not a UUID. The rule filter
matches stored bans only, so an unban that names the rule (withdrawn, deferred
or kept) is never listed, and a duplicate or refused report is not listed.

The dashboard shows these events under **History → Reports**, newest first. It
begins with 100, adds 100 with each **Load more** up to 1,000, and says when
there are older ones. A refresh reads all shown events again in one request,
every 5 seconds for 100 and every 15 seconds for more. The search and the filters
for result, attack, detector and time are sent to this endpoint and stay in the
address of the page. The result shows the `outcome`, and the details show its
reason. The filter offers each outcome plus "Any refusal or failure"
(`guardrail_rejected`, `safelisted`, `conflict` and `failed`). For an
[outgoing report](#outgoing-reports) the list shows the rate that the address
sends. A note under the list points to **Changes** for refusals before storage.
A link with an event UUID as `id` opens the details of that event, however old.
A search text over 256 bytes is not sent, and the last valid results stay.
A rule's full record has a folded **Reports that kept this rule** list, read
only when opened, with time, source and reported rate, 20 at first and **Load
more**. If newer reports arrive after that, **Show latest reports** shows them.
Reports from before outcomes were stored, or removed by retention, can be
missing. A refused report that renewed the rule is not listed either.

Event CSV export walks all matching pages and downloads only after the traversal
succeeds. Failed pages, repeated cursors, duplicate rows and nonadvancing tuples
abort without a partial file. The columns `action`, `direction`, `outgoing_bps`
and `outgoing_pps` stand after `outcome_reason`. This is a live traversal, not a snapshot: new rows
above a visited cursor need a fresh listing and retention may remove rows during
the walk. Export retains matching rows in browser memory; normal SWR caching
also retains loaded rows for the app lifetime. Large-history memory and
100,000-row qualification remain open.

**Response:**

```json
{
  "events": [
    {
      "event_id": "550e8400-e29b-41d4-a716-446655440000",
      "external_event_id": "fm-evt-1234",
      "source": "fastnetmon",
      "event_timestamp": "2026-01-18T10:29:58Z",
      "ingested_at": "2026-01-18T10:30:00Z",
      "pop": "iad1",
      "victim_ip": "203.0.113.10",
      "vector": "udp_flood",
      "protocol": 17,
      "bps": 1200000000,
      "pps": 800000,
      "top_dst_ports_json": "[53,123]",
      "confidence": 0.95,
      "action": "ban",
      "outcome": "mitigated",
      "outcome_reason": null,
      "port_coverage": {"omitted": [], "refused": [], "unknown": []},
      "outcome_mitigation_ids": ["660e8400-e29b-41d4-a716-446655440001"],
      "attack": {
        "state": "open",
        "coverage": "all",
        "rules_refused": 0,
        "rules_live": 1,
        "rule_expires_at": "2026-01-18T10:32:00Z",
        "rules": [
          {
            "mitigation_id": "660e8400-e29b-41d4-a716-446655440001",
            "action_type": "police",
            "expires_at": "2026-01-18T10:32:00Z"
          }
        ],
        "closes_at": "2026-01-18T16:30:00Z"
      }
    }
  ],
  "count": 1,
  "next_cursor": null,
  "has_more": false
}
```

`pop` is the POP whose controller received the event. POPs that share a database
list each other's events. It is `null` for events stored before prefixd recorded
it.

`top_dst_ports_json` is the list as the detector sent it, in its order and with
any repeats; `"[]"` means no ports were reported.

`top_src_ports_json` appears only on events whose detector sent
`top_src_ports`, in the detector's order (`"[]"` when it sent an empty list).

#### Open attacks

`attack` describes the attack that a ban opened when its source has
[`reports_end: true`](configuration.md#open-attacks). It is computed when the
list is read. It shows what prefixd wants installed, not what a router enforces.
A qualifying live FlowSpec rule is renewed at half TTL up to its stop; other
rules end at their deadline. A final automatic grant can be shorter than
`timers.min_ttl_seconds` when the stop is closer; the minimum applies to the
chosen playbook TTL, new rules and operator extensions.

| Field | Meaning |
|-------|---------|
| `state` | `open`, `ended`, or `unknown` when the ban has no final answer: its outcome is `not_recorded` or `failed` |
| `coverage` | `all`: every rule is live and none was refused. `some`: at least one rule is live. `none`: no rule is live. `unknown`: as for `state`. Absent once ended |
| `rules_refused` | Rules refused when the ban was answered |
| `rules_live` | Rules that are active, before their deadline and without a pending withdrawal |
| `rule_expires_at` | The earliest deadline of the live rules; absent without one |
| `rules` | Up to 20 live rules linked to this ban, earliest `expires_at` first, then `mitigation_id`. `action_type` is the stored action. `rules_live` counts all of them, including any beyond 20. Dry-run rules count; observing trials do not. Only [`GET /v1/events/{id}`](#get-event) adds `automatic_stop_at` and `renewal_blocked_reason` to each rule; `GET /v1/events` omits both |
| `closes_at` | When the attack closes if no end arrives |
| `ended_at`, `ended_by` | Once ended: the time, and `unban`, `withdrawal`, `safelist`, `setting`, `max_age` or `mode` |

`attack` is `null` for an event that opened no attack, for an event of another
POP, and for a ban whose processing may still run. A standby controller shows
`null` instead of `unknown`, and `attack=unknown` matches nothing there.

#### Event outcomes

Every stored event records what ingestion did with it when processing finishes.
Final outcomes are write-once. A new ban's `failed` outcome can change when a
retry recovers an attempt that admitted no mitigation. Admission commits
`outcome_mitigation_ids` before any speaker call, so even `not_recorded` or
`failed` can retain IDs after interruption. Those IDs never disappear during
outcome recording or replay. The linked mitigation's current status remains
authoritative; withdrawal and reconciliation may have changed it later.
This covers single, batch and signal-adapter events.
`outcome_mitigation_ids` lists the mitigations the event created, extended or
withdrew, or that covered it (`[]` when none). A failed ban can keep IDs committed before its
failure. `kept_mitigation_ids` lists the mitigations an unban left as they
were, and is omitted when there are none. The `mitigation_id` event filter
reads bans by `outcome_mitigation_ids` only.
`outcome_reason` is `null` for a clean admission or
withdrawal. For `awaiting_corroboration`, and for a ban that only renewed an
earned rule, it matches the response `reason`; a renewal's `warning` follows it.
For `mitigated`, `extended`, `covered` and `dry_run` it names the first refused rule of a
partial admission and includes any destination coverage or omissions from
`warning`. When a different playbook extends a recorded owner, the extended
rule's `reason` names both playbooks. `outcome_reason` includes that notice
with the mitigation ID. The owner's original decision stays unchanged.
For a refused or failed event it carries the ranked error and any
policy omissions, even though the error response has no `warning`.

`port_coverage` records [destination admission gaps](#destination-ports-and-splitting)
as `omitted`, `refused` and `unknown` port lists and the optional
`port_zero_reported` flag, or `null` when not recorded.
The same field appears in [IP history](#ip-history) and the duplicate ban's
`409` response under `event_outcome`.

| Outcome | Meaning |
|---------|---------|
| `mitigated` | Mitigation created: at least one mitigation in enforced mode. Not proof of speaker acceptance or router enforcement; see the linked mitigation |
| `extended` | Mitigation extended: only mitigations that already existed. See the linked mitigation |
| `covered` | Nothing changed: a live [blackhole at transit providers](#blackhole-at-transit-providers) already covers the victim. See the linked mitigation |
| `dry_run` | Created or extended simulated mitigations in dry-run mode; nothing was announced |
| `guardrail_rejected` | Every rule was refused by a guardrail; the reason names the guardrail, quota or setting |
| `safelisted` | The destination is safelisted |
| `no_playbook` | No playbook matched the event, or the matching playbook has no usable step |
| `not_owned` | The destination is not in the inventory |
| `outgoing_only` | [Outgoing report](#outgoing-reports) stored without a destination rule |
| `attack_already_ended` | A detector end was already stored. No rule was created or extended. The audit names the ban and, for a matching ID, the unban |
| `awaiting_corroboration` | Corroboration not met: recorded in a signal group below its effective source count or confidence threshold at ingestion, with the reason in `outcome_reason` and no mitigation. Final for this event ID; a later event that meets the thresholds has its own outcome |
| `conflict` | Refused because a dry-run simulation, a manual mark, another injection owner or an ownership change holds the match |
| `failed` | The request failed after the event was stored; the linked mitigation's status is authoritative |
| `withdrawn` | A detector `unban` withdrew the ban's mitigations |
| `unban_deferred` | A detector `unban` arrived inside the ban's hold; the rule stays until the lowered expiry. Write-once: the mitigation's status is authoritative after it is withdrawn |
| `rule_kept` | A detector `unban` changed no rule. For each one it found, another open attack still needs it, the report that changed it last has no stored end, or it is a [blackhole at transit providers](#blackhole-at-transit-providers), which only an operator or its end stops; see `kept_mitigation_ids` |
| `paused` | A ban received while automatic mitigations were [paused](#automation-pause). It created and extended nothing. Final: a resend after resume is a duplicate |
| `no_active_mitigation` | A detector `unban` found no live mitigation of its source for the victim and withdrew nothing |
| `not_recorded` | Stored before outcomes were recorded, by an older controller after a downgrade, or processing did not finish |

A client-error reason repeats the error the detector received. A server error
is summarized as its HTTP status, for example `503 Service Unavailable; see
controller logs`, so storage and speaker details never reach the event list.
An outcome value this controller does not recognize reads as `not_recorded`.

A policy refusal after storage, such as a prefix playbook with multi-rule steps
(`PrefixMatchRequiresPorts`), still returns 202 `accepted_no_playbook` as
before, but records `guardrail_rejected` and writes a `reject` audit entry.

Refusals that happen before the event is stored, such as a detector prefix
event outside its opt-in, bounds or ownership, a policy with no allowed ports,
a blackhole source outside its allowlist, or every rule owned by a dry-run
simulation, leave no event row, so the detector can retry the same event ID.
They appear only in the audit log; see [event refusal audit](#event-refusal-audit).

---

### Get Event

```http
GET /v1/events/{id}
Authorization: Bearer <token>
```

Returns one stored event and its local [attack](#open-attacks) as a single JSON
object with the same fields as an item of `GET /v1/events`'s `events` array.
`id` is the controller-assigned event UUID, not the detector's external ID.
Viewers can read it. A malformed UUID returns `400`, an unknown UUID `404`.
If a live rule changes between the attack and deadline reads, prefixd reads
both again once and returns `503` if they still disagree. The list response is
unchanged; only this detail adds `automatic_stop_at` and optional
`renewal_blocked_reason` to each entry of `attack.rules[]`.

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "external_event_id": "fm-evt-1234",
  "source": "fastnetmon",
  "event_timestamp": "2026-01-18T10:29:58Z",
  "ingested_at": "2026-01-18T10:30:00Z",
  "pop": "iad1",
  "victim_ip": "203.0.113.10",
  "vector": "udp_flood",
  "protocol": 17,
  "bps": 1200000000,
  "pps": 800000,
  "top_dst_ports_json": "[53,123]",
  "confidence": 0.95,
  "action": "ban",
  "outcome": "mitigated",
  "outcome_reason": null,
  "port_coverage": {"omitted": [], "refused": [], "unknown": []},
  "outcome_mitigation_ids": ["660e8400-e29b-41d4-a716-446655440001"],
  "attack": {
    "state": "open",
    "coverage": "all",
    "rules_refused": 0,
    "rules_live": 1,
    "rule_expires_at": "2026-01-18T10:32:00Z",
    "rules": [
      {
        "mitigation_id": "660e8400-e29b-41d4-a716-446655440001",
        "action_type": "police",
        "expires_at": "2026-01-18T10:32:00Z",
        "automatic_stop_at": "2026-01-18T16:30:00Z"
      }
    ],
    "closes_at": "2026-01-18T16:30:00Z"
  }
}
```

These rule fields are read-only and computed with the same renewal decision
that the scheduler uses:

| Field | Meaning |
|-------|---------|
| `automatic_stop_at` | UTC time. The winning attack's capped stop if renewal can still extend the rule; otherwise `expires_at`. Every attack holding the rule counts, even those outside the current page. |
| `renewal_blocked_reason` | Absent when nothing blocks renewal, including while waiting for half the TTL, when a busy row is skipped for one check, and on the normal last step. Otherwise one fixed value below. |

| Reason | What blocks renewal |
|--------|---------------------|
| `blackhole` | Blackhole rules are not renewed by a playbook or extended through the FlowSpec extension endpoint. A live enforced blackhole can get a later end through [Change Upstream Blackhole](#change-upstream-blackhole); otherwise create a new rule after it stops if protection is still needed. |
| `withdrawal_waiting` | An unban is waiting for its hold deadline, or a withdrawal is pending. A rule with a pending delete no longer counts as live. A true operator extension clears a deferred unban and keeps the rule installed; a pending withdrawal refuses extension. |
| `paused` | Extend the live rule by ID if needed. Resuming automation helps only if another renewal is possible, not after the final grant. |
| `safelisted` | A safelist entry covers the victim; remove it if protection is needed. Extension is refused while it applies. The entry also ended the attack, so renewal does not resume: extend the live rule by ID after the removal. |
| `ownership_conflict` | Another rule owns the match, or ownership is ambiguous. Resolve the conflict so one rule owns it. An extension can still be accepted meanwhile, but renewal stays blocked. |
| `policy_changed` | Current policy no longer selects this rule. Restore the playbook or extend the live rule by ID for longer protection. |
| `no_renewing_attack` | No open attack can renew this rule. Check the detector, or extend the live rule by ID for longer protection. |
| `limit_reached` | The rule reached its maximum age or `guardrails.max_lifetime_seconds`. At the age limit, extend the live enforced FlowSpec rule by ID; the attack age does not cap an operator extension. At the lifetime cap, an extension that would move the deadline is refused with `422`; create a new rule after the rule stops. |

When no source has [`reports_end`](configuration.md#open-attacks) on,
`automatic_stop_at` equals `expires_at`: otherwise eligible rules show
`no_renewing_attack`. A failed read returns an error; it never
becomes a blank field or a guessed reason. A safelisted or no longer owned
network rule is withdrawn by the next full reconciliation pass, although the
detail still shows `expires_at`.

The remedy is chosen from the rule as well as from the reason. The normal last
step and `no_renewing_attack` can extend a live enforced FlowSpec rule by ID;
the attack age does not cap an operator extension. A rule at
`guardrails.max_lifetime_seconds` cannot be extended even when
`renewal_blocked_reason` is absent on its final step: an extension that would
move the deadline returns `422 lifetime_cap_exceeded`, and a new rule can be
created after the rule stops. The FlowSpec extension endpoint refuses blackholes
too; a live enforced blackhole can get a later end through [Change Upstream
Blackhole](#change-upstream-blackhole), and otherwise needs a new rule after it
stops. A dry-run simulation cannot be extended and provides
no protection; use enforced mode if protection is needed. A true extension
clears a deferred unban hold; a pending withdrawal refuses extension. Dry-run
rules give the same answer as enforced rules; the event's outcome already marks
the mode. These fields and times are controller intent, not proof of router
enforcement. `prefixdctl events show` prints them; see the
[CLI reference](cli.md#show-an-event).

---

### Reported Attack Rates

```http
GET /v1/events/rates?window=60m
Authorization: Bearer <token>
```

What detectors reported over time, for charts: one value per attack and step,
not the traffic a router measured. `window` is `15m` (default), `30m` or `60m`;
anything else gets `400`. Every window has 60 equal steps of 15, 30 or 60
seconds, aligned to the clock. The last one contains `generated_at` and is still
running. Viewers can read it; a detector token gets `403`.

```json
{
  "pop": "iad1",
  "generated_at": "2026-01-18T10:29:30.25Z",
  "start": "2026-01-18T09:30:00Z",
  "end": "2026-01-18T10:30:00Z",
  "window_seconds": 3600,
  "step_seconds": 60,
  "hold_seconds": 900,
  "series": [
    {
      "victim_ip": "203.0.113.10",
      "vector": "udp_flood",
      "last_report_at": "2026-01-18T10:28:10Z",
      "bps": [null, 1200000000],
      "pps": [null, 800000]
    }
  ],
  "other": null,
  "total": { "bps": [null, 1200000000], "pps": [null, 800000] },
  "series_count": 1,
  "has_more": false
}
```

The example shows two of the 60 values in each list.

- **A value repeats** until the source's next report, its unban or 15 minutes
  (`hold_seconds`), because many detectors report an attack once.
  `last_report_at` is the newest report with a rate from any source: later
  values repeat an earlier report. A step keeps only its highest report, and
  that value is what repeats, also when the source sent a lower one later in the
  same step, even after an unban.
- **`null` is not zero.** It means that no report counts in that step. A
  reported `0` stays `0`. `bps` and `pps` are separate, and a missing one is
  never calculated from the other.
- **One attack is one victim and one vector.** `udp_flood` and
  `udp_amplification` of a victim are the same attack, as for an unban, and
  `vector` is the name in the report with the highest `bps` shown, or the
  highest `pps` if there is no `bps`; the newest wins a tie. A prefix and a host
  inside it are separate attacks, and so is `unknown`, so `total` can count the
  same traffic twice.
- **Sources are not added up.** The value of a step is the highest report of
  each source in it, and then the highest source. Two sources that each see a
  part of an attack therefore show less than the sum.
- **An unban** ends the values of its source for the victim and vector;
  `unknown` ends every vector. This also applies to an unban that names one
  event ID, such as a resolved Alertmanager alert. The step keeps a report that
  came before the unban in the same step.
- **Time is when prefixd stored the event** (`ingested_at`), not the detector's
  `timestamp`, so a late report counts when it arrives. After the controller's
  clock steps back, events stored ahead of it wait until it catches up.
- `series` has at most 8 attacks, the highest `bps` first, then `pps`. `other`
  adds up the rest, with their number in `series`, or is null. `total` covers
  all `series_count` attacks.
- `pop` is the controller that answered. Like [List Events](#list-events), the
  values cover every event in its database, also those of other POPs.

An answer is reused for 5 seconds, so `generated_at` can be that old. A read
takes at most 3 seconds and shares the [limit of two
reads](#list-observed-rules) with the observation reports. When it fails, all
requests that waited for it get `503 storage_unavailable`, never a partial
answer; try again.

### Observed Playbook Totals

```http
GET /v1/playbooks/observations?playbook=udp_flood_tuned
Authorization: Bearer <token>
```

Would the playbook have acted on events that went unprotected? Compare
`real_outcomes` with the proposed rules. These are estimates, not evidence
that a router installed a rule or stopped an attack. Access is the same as for
[observed rules](#list-observed-rules).

`start` (inclusive) and `end` (exclusive) are RFC3339 timestamps. `end`
defaults to now and `start` to seven days before `end`. `playbook` filters
by exact name at observation time, before grouping. A blank name, a NUL,
more than 128 bytes, an invalid timestamp or `start >= end` gets `400`.

The answer gives `pop`, `start`, `end` and `oldest_kept` (the first retained
decision's time at this POP regardless of filters, or null). `playbooks`
lists up to 100 policy versions by newest decision first. If `has_more` is
true, narrow the window or select a name. `observing_without_records` lists
current observing names matching the filter whose policies have no matching
records, even after checking versions beyond the first 100.

| Field per version | Meaning |
|---|---|
| `playbook`, `playbook_hash` | Name at the newest decision and the policy it used. Renames stay together; edits start another version |
| `observing` | A playbook observes with this exact policy now, under any name |
| `first_observed_at`, `last_observed_at` | Earliest and latest observation timestamps in the window |
| `events` | Distinct event IDs |
| `results` | Row counts for `would_apply`, `refused`, `awaiting_corroboration` and `not_evaluated`, including zeros |
| `refusals` | Refused and not evaluated rows by code |
| `real_outcomes` | Distinct event IDs per actual outcome among `would_apply` rows. Two rules for one event count once per outcome |
| `added_rules`, `added_rule_seconds` | Number and combined duration of separate runs of new rules, including fractional seconds |

Only `would_apply` rows with `effect: create` add rules. Each starts at
`observed_at` and stops at expiry, `end` or now, whichever comes first.
An unban can shorten it, but not before the hold ends. A clock step that
puts the stop before the start contributes nothing. Overlapping or touching
times for the same policy and match count as one run, even across sources.
One source's unban does not end another's run.

`not_checked` includes [the list's limits](#list-observed-rules) plus
`max_lifetime_across_repeats` (repeats can merge past the lifetime cap)
and `started_before_window` (earlier starts contribute nothing, even if
still running). Both endpoints share the read limit below.

### List Observed Rules

```http
GET /v1/playbooks/observations/rules
Authorization: Bearer <token>
```

What [observing playbooks](configuration.md#observe-a-playbook-before-enforcing-it)
would have done with the bans at this controller's POP, last decided first.
**None of these rules exists.** Access is the same as for [events](#list-events). For one
event, pass its `event_id`.

| Param | Type | Description |
|-------|------|-------------|
| `event_id` | UUID | Exact event |
| `playbook` | string | Exact name when it was observed, at most 128 bytes without NUL |
| `result` | string | `would_apply`, `refused`, `awaiting_corroboration` or `not_evaluated` |
| `limit` | integer | Max results (default 100, max 1000); `0` is refused |
| `cursor` | string | Opaque `o1` continuation from the previous `next_cursor` |
| `start` | string | RFC3339 start (inclusive) |
| `end` | string | RFC3339 end (exclusive) |

```json
{
  "observations": [
    {
      "sequence": 4211,
      "observation_id": "7d5c0a0e-61d8-4b8e-9a53-0f6f0c1f7a11",
      "pop": "iad1",
      "event_id": "550e8400-e29b-41d4-a716-446655440000",
      "external_event_id": "fnm-1234",
      "source": "fastnetmon",
      "victim_ip": "203.0.113.10",
      "direction": "incoming",
      "vector": "udp_flood",
      "observed_at": "2026-12-22T14:05:00.123456Z",
      "checked_at": "2026-12-22T14:05:00.13187Z",
      "playbook": "udp_flood_tuned",
      "playbook_hash": "b1cbcb0e65698fc263766c2692792f42c2b58bd26d029e9ef62db9e7e723e81c",
      "selection": {
        "playbook": "udp_flood_tuned",
        "step_index": 0,
        "rule_index": null,
        "chunk_index": 0,
        "original_vector": "udp_flood",
        "effective_vector": "udp_flood",
        "fallback_reason": null
      },
      "scope_hash": "5794a93022069fb6af42740510f6532d",
      "match_criteria": { "dst_prefix": "203.0.113.10/32", "protocol": 17, "dst_ports": [53] },
      "action_type": "discard",
      "rate_bps": null,
      "ttl_seconds": 120,
      "unban_hold_seconds": 0,
      "result": "would_apply",
      "refusal_scope": null,
      "code": null,
      "reason": null,
      "effect": "extend",
      "live_mitigation_id": "3f2b8a52-1d53-4f0e-8c3a-6f6a3f1f2b10",
      "effective_action_type": "police",
      "effective_rate_bps": 5000000,
      "effective_expires_at": "2026-12-22T14:07:00.123456Z",
      "effective_unban_hold_until": null,
      "event_outcome": "extended",
      "event_mitigation_ids": ["3f2b8a52-1d53-4f0e-8c3a-6f6a3f1f2b10"],
      "unban_reported_at": null
    }
  ],
  "count": 1,
  "has_more": false,
  "oldest_kept": "2026-12-20T09:41:12.004511Z",
  "not_checked": ["blackhole_quotas", "quotas_across_observed_events", "scrubber_diversions",
    "group_corroboration_already_met", "group_evidence_of_refused_events",
    "signal_groups_over_1000_signals", "smaller_rule_renewals", "pauses_between_rules",
    "rule_end_after_unban", "speaker", "router"]
}
```

- `result` is the observing playbook's. `refused` has the `code` and `reason` that
  enforce mode would give for this event. Its `refusal_scope` is `event` when the
  whole event would be refused, and `rule` when other rules of it could still
  apply. `not_evaluated` is not a refusal: the rule could not be judged.
- `observed_at` is when prefixd began to admit the event's rules. For an event
  that ended before that, it is the moment before policy was applied, not the
  later refusal. `checked_at` is when live rules, quotas and the safelist were
  read for the comparison, usually milliseconds later. When a record waited more than 10 seconds, nothing is
  compared: the result is `not_evaluated` and `checked_at` is null.
- `effect` says what enforce mode would have done with a rule that `would_apply`:
  `create` one, or `extend` the live rule in `live_mitigation_id`. An extended
  rule keeps its own action and rate. `covered` means that this live rule is a
  [blackhole at transit providers](#blackhole-at-transit-providers), which would
  not have changed at all. `effective_action_type`,
  `effective_rate_bps`, `effective_expires_at` and `effective_unban_hold_until`
  show the rule that would then have been live. `action_type`, `rate_bps`,
  `ttl_seconds` and `unban_hold_seconds` are what the playbook asks for.
- `event_outcome` and `event_mitigation_ids` say what prefixd really decided:
  the event's [outcome](#event-outcomes) and the real rules it created, extended
  or [kept after a refusal](#rule-renewed-after-a-refusal). An event refused
  before storage is listed too, but `GET /v1/events` does not have it. A
  controller that lost its fence just after the decision can still have answered
  `503`.
- An `event_id` can have more than one set of rows. A stored event that failed
  without a rule keeps its ID when it is tried again, and each attempt is a new
  decision. A refused event that is sent again gets a new ID.
- `selection`, `match_criteria` and `action_type` are null, and `scope_hash` is
  empty, when policy refused before it made a rule.
- `playbook_hash` changes when the playbook is edited, not when it is renamed or
  switched.
- `direction` is `incoming`, `outgoing` or null for an older observation or
  a report without a recognized direction.
- `unban_reported_at` is when a matching unban report of the same source arrived.
  It does not say that the rule would have ended: a hold keeps it until the hold
  ends, and another report of the same source that extended the rule can have kept
  it. Null also when the report was not recorded.
- `sequence` is the order of the decisions, also when the clock stepped back. It
  has gaps. Pages follow it.
- `oldest_kept` is the `observed_at` of the oldest row that is still stored for
  this POP, whatever the filters. [Older rows were
  removed](configuration.md#observe-a-playbook-before-enforcing-it).

Not checked, in any row:

| `not_checked` | Meaning |
|---------------|---------|
| `blackhole_quotas` | A blackhole that `would_apply` may still exceed its quotas |
| `quotas_across_observed_events` | Observed rules use no quota, so many events together may exceed one |
| `scrubber_diversions` | Whether a diversion of the victim is active |
| `group_corroboration_already_met` | In enforce mode, a pass that the group earned earlier counts again while the policy that earned it is unchanged. A row uses no stored pass: the group's evidence has to meet the thresholds at every event |
| `group_evidence_of_refused_events` | A ban refused before its group was read is judged alone. A second source already in the group can change that answer |
| `signal_groups_over_1000_signals` | The rows are `not_evaluated` |
| `smaller_rule_renewals` | While a larger playbook waits or is refused, enforce mode can [renew the smaller rule](#rule-renewed-after-a-refusal). The row does not show that |
| `pauses_between_rules` | An automation pause that begins between two rules of the event stops the later ones |
| `rule_end_after_unban` | Whether the reported unban would have ended the rule |
| `speaker`, `router` | Whether the rule would be accepted, installed or effective |

Two reads (lists, totals, [attack rates](#reported-attack-rates) or
[outgoing attacks](#list-addresses-that-sent-attacks)) can run at a time, each for at most 3 seconds. Another one, and one that
takes longer, gets `503 storage_unavailable`; try again. `400` names an invalid
filter, `limit` or cursor.

## Mitigations

### List Mitigations

```http
GET /v1/mitigations
Authorization: Bearer <token>
```

**Query Parameters:**

| Param | Type | Description |
|-------|------|-------------|
| `status` | string | Filter by one or more statuses (comma-separated): `active`, `expired`, `withdrawn`. Legacy `pending`, `escalated` and `rejected` are still accepted and match stored rows, but this version produces none of them. `rejected` is no longer produced since 0.20.0; rows stored by 0.19 and earlier remain. Live intent is `active` and `escalated`; a stored `pending` row is not live and cannot be withdrawn. `withdrawing` selects rows with a still-pending durable withdrawal request whatever their stored status. It is a union with stored statuses, like any other multi-value status filter: `status=withdrawing` alone selects only rows with a pending request, and `status=active,withdrawing` selects rows whose stored status is `active` or that have a pending request |
| `customer_id` | string | Exact case-sensitive customer ID without NUL |
| `q` | string | Literal case-insensitive substring of target, vector, customer ID or mitigation UUID; at most 256 UTF-8 bytes and no NUL. Empty matches every row; `%`, `_` and backslash have no wildcard meaning |
| `victim_ip` | string | Filter by target without NUL: host IP or exact CIDR, compared as an address, so every stored spelling matches (`2001:0db8::0010` and `2001:db8::10`, `::ffff:203.0.113.10` and `203.0.113.10`); no containment matching. A value that is not an address is compared as sent, so `victim_ip=any` matches source-only rules |
| `pop` | string | Exact case-sensitive POP identifier; omitted or literal `all` lists every POP |
| `acknowledged` | boolean | Filter by acknowledged status (`true`/`false`) |
| `limit` | integer | Max results (default 100, max 1000) |
| `sort` | string | `created_at` (default) lists the newest first, `expires_at` the next to expire first. Any other value returns `400` |
| `cursor` | string | Opaque `m1` (`sort=created_at`) or `mx1` (`sort=expires_at`) continuation from the previous `next_cursor` (maximum 128 bytes) |
| `start` | string | RFC3339 start (inclusive); see [list filters](#list-filters) |
| `end` | string | RFC3339 end (exclusive); see [list filters](#list-filters) |

`q` combines with the other filters before ordering, cursor continuation and page limits.
It searches persisted rows, including customer IDs no longer in the current inventory.
Oversized searches and searches containing NUL return `400`. `customer_id` and
`victim_ip` containing NUL return `400`; ordinary exact matches, including
`victim_ip=any`, are unchanged.

A concrete `pop` filters rows before ordering, cursor continuation and page limits.
Identifiers match stored values exactly, including case, spaces and Unicode;
unknown identifiers return an empty page. Empty identifiers and identifiers containing
NUL return `400`. Omission and literal `all` both preserve the global listing scope.

Pages use descending `(created_at, mitigation_id)` order, so equal creation timestamps
remain complete across page boundaries. Copy `next_cursor` unchanged and keep the
same filters and `sort` while paging; omit `cursor` to start a fresh listing. The cursor is
opaque: clients must not construct or interpret its contents.

`sort=expires_at` uses ascending `(expires_at, mitigation_id)` order, so rules past
their expiry come first. Combine it with live statuses, such as
`status=active,escalated,withdrawing`: ended rules keep their old `expires_at` and
would fill the first pages. An extension or a deferred unban changes `expires_at`,
so a rule that changes between two pages can appear twice or be missed. Read the
first page again for the current order. A cursor from one order returns `400` with
the other.

Malformed, oversized and superseded timestamp-only mitigation cursors return
`400` with a JSON `error`; restart from the first page to obtain a current cursor.
The `mitigations`, `count`, `next_cursor` and `has_more` response fields are unchanged.
A persisted row that cannot be decoded fails the entire page with `500`, including
a corrupt lookahead row; it is never silently omitted or reported as end of history.

`count` is this page's row count, not a global total. The dashboard loads the
first rows of the chosen order, sends search, filters and order to the server, and
adds the following rows to the same list on demand, up to the first 1,000. It says
when there are more.

`withdrawal_pending` has three states. It is absent from responses that did not
read the withdrawal ledger, including mitigation create, extend and withdraw
responses, WebSocket mitigation messages, IP history responses and dashboard
CSV export; absence means the withdrawal state is unknown. It is `null` when the
ledger was read and no durable withdrawal request is outstanding. When set, the
controller has saved the original deletion intent before the first speaker
attempt; dry run, standby and rows of another POP are not retried by this
controller:

```json
"withdrawal_pending": {
  "requested_at": "2026-01-18T10:31:20Z",
  "operation_id": "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f",
  "actor": "alice",
  "reason": "alice: false positive"
}
```

`requested_at` and `operation_id` are returned to every authenticated role.
`actor` and `reason` require the Operator role or above and are omitted below
it, matching the audit-log permission. The fields are the immutable values
recorded on the first request and survive restarts and repeated attempts. The
ledger does not persist failed-attempt text, so there is no `last_error` field;
its absence is not evidence that every attempt succeeded. A stored row can
remain `active` after its `expires_at` while this request is pending, so the
object distinguishes a rule awaiting cleanup from one whose deletion is
confirmed. A failure to read the withdrawal ledger fails the listing with `500`;
it is never reported as `withdrawal_pending: null`. Each page reads its rows and
pending requests in one query, not one query per row. The detail endpoint reads
the row and pending request in one query and returns the same three-state field.

The search input checks UTF-8 bytes before submitting typed or deep-linked
queries. An invalid draft stays visible with an accessible error while results
and the CSV export keep the last valid query. Every filter is in the address of
the page, so a reload, Back and a shared link keep it. Without a status in the
address, the page asks for `active`, `escalated` and `withdrawing`, the rules that
can still be in effect; `status=all` in the address asks for every status.
Customer choices come from the current configured inventory;
POP choices come from `/v1/pops`. Empty choices and the reserved lowercase POP
identifier `all` are omitted; the API treats `pop=all` as the global listing scope.
An identifier named `All` remains an exact filter. Search can still find historical
customer IDs.
Selection and select-all apply to the loaded rows, up to the 100 targets that
one request takes. The bulk action reads `Withdraw selected (N)`, and its
confirmation lists the selected targets with their scope, action and expiry from
the snapshot taken when it opened. A background refresh does not rewrite that
snapshot; a row whose target ended or changed is marked on that row. When a
filter, the search or the order changes, the selection is cleared and the
confirmation closes. After a request was sent it stays open for the results and
the retry. Results name the targets and show each failure's reason. The target
list scrolls by keyboard while the count and confirm action stay visible.

`Retry failed (N)` resends only failed targets. `Retry unknown (N)` resends
targets whose outcome is unknown. A missing response affects only the targets
in that attempt. The reason becomes read-only after the first recorded result,
including an unknown outcome. You can correct it after a request rejection
that recorded no results. The dashboard never retries completed targets or
those the API reports as `not active`. It shows the latter as `No longer active`,
not as failures or withdrawals by this request. For a row whose withdrawal
state is pending or unknown, the dashboard offers no withdraw action until a
fresh read decides; if that read fails, it says the state is unknown without
blocking the other rows. When the dialog closes with nothing left to retry, the
list shows both counts separately. Local completion is recorded in the audit
log; it does not verify router convergence or traffic filtering.

Dashboard CSV export walks every matching cursor page and downloads a file only
when all pages succeed. It retains the completed export in browser memory, so
memory use grows with export size. This is a live traversal, not a point-in-time
snapshot: status changes during export may change which rows match, and new rows
above a visited cursor require a fresh listing. A failed page produces an error
and no partial CSV. CSV timestamps remain UTC. CSV output has fixed columns and
does not include `withdrawal_pending`; use the list or detail response for that
state. In every dashboard CSV each cell is in quotes, and text that a spreadsheet
could take for a formula has a `'` in front of it.

**Response:**

```json
{
  "mitigations": [
    {
      "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
      "scope_hash": "scope_abc123",
      "status": "active",
      "customer_id": "acme",
      "service_id": "dns",
      "pop": "iad1",
      "victim_ip": "203.0.113.10",
      "vector": "udp_flood",
      "action_type": "police",
      "rate_bps": 10000000,
      "dst_prefix": "203.0.113.10/32",
      "protocol": 17,
      "dst_ports": [53],
      "src_ports": [],
      "fragment": null,
      "packet_length": null,
      "tcp_flags": null,
      "icmp_type": null,
      "icmp_code": null,
      "created_at": "2026-01-18T10:30:00Z",
      "updated_at": "2026-01-18T10:30:00Z",
      "expires_at": "2026-01-18T10:32:00Z",
      "withdrawn_at": null,
      "triggering_event_id": "550e8400-e29b-41d4-a716-446655440000",
      "last_event_id": "550e8400-e29b-41d4-a716-446655440000",
      "reason": "Vector policy: udp_flood",
      "acknowledged_at": null,
      "acknowledged_by": null,
      "origin_mode": "enforced",
      "unban_hold_until": null,
      "deferred_by": null,
      "withdrawal_pending": null,
      "correlation": null
    }
  ],
  "count": 1,
  "next_cursor": null,
  "has_more": false
}
```

`action_type` is `discard`, `police`, `mark` (manual VPN destination rules) or
`blackhole`. Mark rows carry the optional exact `dscp` value (0-63). VPN rows
carry optional `vpn_scope` and may carry `route_targets`; a blackhole carries the
optional `blackhole` object described under
[manual blackhole](#manual-blackhole). Global FlowSpec rows omit these fields.

`src_ports`, `fragment` and `packet_length` are the
[ADR 028](../adr/028-amplification-matches.md) match components, in canonical
form. `src_ports` is a sorted, deduplicated list of UDP source ports (`[]` when
the rule does not match source ports). `fragment` is `"non_first"` for a rule
that matches non-first IP fragments, otherwise `null`. `packet_length` is an
inclusive total IP length range such as `{"min": 1000, "max": 65535}`, otherwise
`null`. The three fields are present in every mitigation response and WebSocket
message; controllers before this release omit them, which means none of the
components.

`tcp_flags` is the [TCP flags match](#tcp-flags-matches), for example
`{"set": ["syn"], "not_set": ["ack"]}`, otherwise `null`. Older controllers
omit it, which means no TCP flags component.

`icmp_type` and `icmp_code` are the
[ICMP type and code match](#icmp-type-and-code-matches), exact values from 0 to
255, otherwise `null`. A present `0` is a value, not absence. Older controllers
omit both fields, which means no ICMP selector.

`origin_mode` records the operation mode that admitted the mitigation:
`dry-run` for a simulation that prefixd never announced, or `enforced`. It is
`null` for rows created before origin tracking that startup has not tagged;
treat `null` as unknown, never as enforced. The field is always present.

`unban_hold_until` is the time until which a detector unban is deferred: the
hold of the latest ban, or `expires_at` if that is earlier. It is `null` when no
hold applies. When renewal or an extension raises `expires_at`, this value can
rise with it, up to the full hold. `expires_at` remains the time at which the
rule is due to end. While an active mitigation has a deferred unban,
`deferred_by` is an object with `operation_id`, `event_id`, `source` and
`deferred_at`; it is `null` otherwise, including on terminal rows. A deferral
lowers `expires_at` to `unban_hold_until`.

For detector mitigations admitted since migration 032, `policy_decision`
has `status: "recorded"` with `version`, `selection` and a short `reason`.
The list omits the decision's correlation snapshot. [Get Mitigation](#get-mitigation)
returns the full decision. Manual and older mitigations omit `policy_decision`:
the controller cannot recover a decision from the current playbooks. A stored
decision this controller cannot read, from a newer controller or damaged, is
`{"status": "unreadable"}`; the row itself still expires, withdraws and
reconciles normally.

For correlated mitigations, the separate `correlation` field summarizes
the group at admission. Older rows can show the group's last known values:

```json
{
  "correlation": {
    "signal_group_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
    "derived_confidence": 0.75,
    "source_count": 2,
    "corroboration_met": true
  }
}
```

When correlation is disabled or the mitigation was created by a single source without corroboration, the `correlation` field is `null` or absent.

### Preview Manual FlowSpec Admission

```http
POST /v1/mitigations/preview
Authorization: Bearer <token>
Content-Type: application/json
```

Optional, authenticated **Operator** check of the same discard/police request
body used by [creation](#create-mitigation). Blackhole preview is unavailable.
The endpoint shares creation's input preparation, whole-prefix ownership,
canonical source match, stored owner/pending-withdrawal, safelist overlap,
prefix/TTL/port/match guardrails, active quotas, recent-creation rate and adapter
capability checks. Only the stored safelist counts; it takes in the configured
entries when a controller first becomes active.

A successful check returns `200`:

```json
{
  "outcome": "admissible",
  "checked_at": "2026-10-23T09:50:00Z",
  "mode": "enforced",
  "speaker_state": "unobserved",
  "candidate": {
    "victim_ip": "203.0.112.0/22",
    "customer_id": "allocation",
    "service_id": null,
    "pop": "iad1",
    "scope": { "dst_prefix": "203.0.112.0/22", "protocol": 17, "dst_ports": [443] },
    "action": { "action_type": "discard" },
    "ttl_seconds": 300,
    "expires_at_cap": null
  },
  "failed_check": null,
  "reason": null
}
```

`warning` is present only when the destination is a single address that belongs
to no inventory customer. Creation remains allowed; an unowned CIDR is refused
at `ownership`. The same warning appears on global and VPN-scoped previews. For
a destination rule, the `create` audit entry records `destination_owned: true`
for an owned destination (including detector-created rules) and `false` for an
unowned single address, where `customer_id` is null. Source-only VPN rules have
no destination and omit `destination_owned`.

`candidate.scope` preserves every source/protocol/port/fragment/packet-length
component. Destination scope is canonical even when legacy bare-host identity
spelling is retained. `ttl_seconds` is the requested lifetime, not a reserved
expiry; the optional `expires_at_cap` remains an absolute ceiling. `mode` is the
configured controller mode. A global preview never saves an event, mitigation, audit
entry or withdrawal, and never sends a speaker RPC or updates mutation counters.
A scoped VPN preview also checks family support locally without a speaker RPC (see
[VPN FlowSpec admission](#vpn-flowspec-admission)).
It neither consumes nor reserves a quota/rate slot. Ordinary HTTP request
metrics and rate limiting still apply.
`candidate.action.action_type` is `discard`, `police` or `mark`; blackhole is not
a FlowSpec action.

| HTTP | Outcome | Meaning |
|------|---------|---------|
| 200 | `admissible` | Controller-side checks passed at `checked_at` |
| 400 | `refused` | Invalid destination, action, rate, protocol, source prefix or TTL policy; blackholes unsupported |
| 409 | `refused` | Stored ownership, pending withdrawal or target conflict |
| 422 | `refused` | Guardrail, safelist or quota refusal |
| 503 | `unavailable` | `lookup_unavailable`: a required safety read could not complete; diagnostics are sanitized |

Refusals include the creation error `code`, such as `validation_failed` (400),
`conflict_speaker_target` (409), `safelisted` or `quota_exceeded` (422).
Admissible responses omit `code`. `failed_check` identifies `input`, `target`, `ownership`, `safelist`,
`guardrails`, `creation_rate`, `capability`, `lifetime` or `timeout`; `reason`
gives safe detail. A safelisted target is a guardrail refusal (`422`,
`failed_check: "guardrails"`); `safelist` appears only when the safelist read
itself fails (`503`, `unavailable`). Invalid match capabilities currently return `400`, as creation does.
Global, VPN destination and source-only previews all keep `failed_check` and
`reason` on refusal or unavailability. Never send creation after a refused or
unavailable preview.
The candidate remains present after successful preparation even when a later
check refuses it or becomes unavailable. It is null when preparation fails.
Never interpret a safety-read error as an empty inventory or a passed check.

The preview is a read-only snapshot and does not take the lifecycle mutex, so
it never delays detector ingest, expiry or withdrawal. Its reads can straddle a
concurrent change; creation rechecks everything under lifecycle serialization.
A five-second deadline covers inventory preparation and all safety reads. A
timeout returns `503`, `outcome: "unavailable"` and `failed_check: "timeout"`,
retaining the candidate if preparation completed. This deadline does not apply
to creation, persistence or COMMIT.

Each preview database read runs in its own read-only transaction with a
transaction-local statement deadline within the remaining request budget,
leaving time for cleanup. The setting ends with the transaction and the
connection returns to the pool, so cancelled queries and changed session
settings cannot retain shared pool capacity or affect normal operations. A server deadline returns `503` with
`outcome: "unavailable"` at the affected `failed_check` (for example `ownership`);
the outer request deadline uses `failed_check: "timeout"`. Both preserve an
already prepared candidate and save no intent. A retry reruns all checks.

Authentication failures use `401`/`403`. Like creation, this POST is restricted
to the active controller: standby returns `503` with the ordinary
[error body](#error-responses), not an admission preview. Malformed JSON or field
types use the framework rejection body, also outside the preview schema.

This is an observation, not an authorization token. Creation reruns all checks
under lifecycle serialization and still enforces quota/rate admission atomically.
Other POPs can consume shared capacity after the observation. Speaker-side
injection ownership, availability, local acceptance, export and router
installation remain unobserved; creation may still fail or retain unconfirmed
intent. Dry-run creation remains a persisted simulation, distinct from this
side-effect-free check.

The dashboard's **Check admission** action is optional. It displays the exact
server candidate and refusal/unavailability, follows the operator's timezone,
and clears results whenever an input changes. Creation remains available with
its ordinary guardrails and always rechecks. An older controller or a malformed
response is shown as unavailable, never as passed.

The workflow is informed by Wanguard's inspectable action preconditions and
manual routing controls. Reusing prefixd's own admission policy without adding
packet inspection is a product decision; those sources do not qualify prefixd
or prove router enforcement. See the official
[Response guide](https://docs.andrisoft.com/wanguard/latest/Configuration__Network__Policy__Response.html#response-actions)
and [Routing guide](https://docs.andrisoft.com/wanguard/latest/Reports__Tools__Routing.html#active-bgp-announcements).

### Create Mitigation

```http
POST /v1/mitigations
Authorization: Bearer <token>
Content-Type: application/json
```

Directly create a mitigation with the exact parameters provided, skipping playbook
evaluation. The dashboard's "Add rule" and "Custom rule" forms post here; "Add
rule" is filled in from the first playbook for the chosen attack vector that sets
no source, customer, service or size matcher, apart from its TTL, and posts no
event, so the rule is audited under the operator who submitted it.

**Request:**

```json
{
  "operator_id": "jsmith",
  "reason": "Manual mitigation for ongoing attack",
  "victim_ip": "203.0.113.10",
  "protocol": "udp",
  "dst_ports": [53],
  "action": "police",
  "rate_bps": 10000000,
  "ttl_seconds": 300
}
```

**Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `operator_id` | string | no | Legacy field, ignored; authenticated operator identity is authoritative |
| `reason` | string | yes | Reason for the mitigation |
| `victim_ip` | string | yes | Bare IPv4/IPv6 address or aligned destination CIDR for discard/police; default bounds allow only `/32` and `/128`. Blackholes require a bare host IP |
| `protocol` | string | conditional | Required for `"discard"` and `"police"`: `"udp"`, `"tcp"`, `"icmp"` (IPv4 protocol 1), `"icmpv6"` (IPv6 protocol 58), or `"any"`; `""` also selects any protocol. Omit for `"blackhole"` |
| `dst_ports` | array | no | Destination ports (default `[]`). prefixd sorts them and removes repeats before preview and creation. More than `guardrails.max_ports` distinct ports (default 5) are refused with 422; manual rules are not split. Refused with 400 for `"icmp"` and `"icmpv6"`, which have no ports. |
| `src_prefix` | string | no | Same-family source CIDR; requires `guardrails.allow_src_prefix_match`. Host bits are cleared. Discard, police and VPN `mark`; refused for `blackhole`; see [source-prefix matches](#source-prefix-matches) |
| `src_ports` | array | no | UDP source ports (default `[]`, which means not matched). Discard, police and VPN `mark`; refused for `blackhole`; see [amplification matches](#amplification-matches) |
| `fragment` | string | no | `"non_first"` matches non-first IP fragments. Discard, police and VPN `mark`; refused for `blackhole` |
| `packet_length` | object | no | `{"min": N, "max": M}`, an inclusive total IP packet length. Discard, police and VPN `mark`; refused for `blackhole` |
| `tcp_flags` | object | no | `{"set": [...], "not_set": [...]}`; needs `"protocol": "tcp"` and `guardrails.allow_tcp_flags_match`. See [TCP flags matches](#tcp-flags-matches) |
| `icmp_type` | integer | no | Exact ICMP type 0-255; needs `"protocol": "icmp"` on IPv4 or `"icmpv6"` on IPv6 and `guardrails.allow_icmp_type_code_match`. Cannot share a rule with `dst_ports`, `src_ports`, `tcp_flags`, `fragment` or `packet_length`. See [ICMP type and code matches](#icmp-type-and-code-matches) |
| `icmp_code` | integer | no | Exact ICMP code 0-255; requires `icmp_type` and the same protocol, conflict and guardrail rules. See [ICMP type and code matches](#icmp-type-and-code-matches) |
| `action` | string | yes | `"discard"`, `"police"` or `"blackhole"` (Admin only, see [manual blackhole](#manual-blackhole)) |
| `confirm_victim_ip` | string | conditional | Required for `"blackhole"`: must exactly equal `victim_ip` |
| `upstreams` | array | no | Names of transit providers (default `[]`, a local blackhole). A nonempty list is refused for other actions; see [blackhole at transit providers](#blackhole-at-transit-providers) |
| `confirm_untested_providers` | array | conditional | Exactly the selected providers without a recorded test for the victim's address family. A nonempty list is refused for other actions |
| `rate_bps` | integer | conditional | Positive, exactly representable traffic rate for `"police"`; omit or use `null` for `"discard"` |
| `ttl_seconds` | integer | yes | Requested time-to-live; subject to configured minimum and maximum |
| `expires_at_cap` | RFC 3339 timestamp | no | Initial creation's absolute expiry ceiling, for maintenance recreation |

Reasons on manual creation, single/bulk withdrawal and safelist additions accept
up to 1,024 UTF-8 bytes. Manual creation and safelist additions accept an empty
string; a withdrawal reason must contain non-whitespace text. Manual creation and
withdrawal require a string `reason`; safelist additions also accept an omitted
or `null` reason. Authorized requests with an overlong reason, or a withdrawal
with a blank one, return `400`; a NUL returns `400 validation_failed` naming
`reason` as described under [operator text](#operator-text); a missing or
non-string required reason returns `422`. Withdrawal records add the
authenticated actor prefix after checking the submitted reason.

Policing rates must round-trip exactly through the speaker's `f32` bytes/second
encoding. Rates of 1, 7, 8 and 9 bits/second are supported, including fractional
bytes/second. Zero, missing rates and values such as 16,777,217 bits/second or
`18446744073709551615` that lose precision are rejected with `400` before intent
is saved or the speaker is called. Discard requests must not carry a rate.

ICMP selectors must match the victim's address family: use `"icmp"` for IPv4
and `"icmpv6"` for IPv6. A mismatch, or either one with `dst_ports`, returns
`400` before intent is saved or the speaker is called. For example, an IPv6 ICMP discard request is:

```json
{
  "reason": "Manual ICMPv6 mitigation",
  "victim_ip": "2001:db8::10",
  "protocol": "icmpv6",
  "action": "discard",
  "ttl_seconds": 120
}
```

When `expires_at_cap` is supplied, the saved expiry is the earlier of that cap
and the normal requested TTL deadline. Validation happens after awaited
preflight, under lifecycle serialization. An expired cap or remaining lifetime
below the configured minimum returns `422` without saving intent or announcing.
Remaining time is never rounded upward; the ordinary TTL guardrails still apply.
The cap applies to initial creation only. Subsequent detector events can extend
the stored expiry, so pause all creation and extension inputs during maintenance.

#### Destination CIDRs

Manual discard and police requests can match a whole destination network, for
example UDP port 443 across an attacked IPv4 `/22`:

```json
{
  "victim_ip": "203.0.112.0/22",
  "protocol": "udp",
  "dst_ports": [443],
  "action": "discard",
  "ttl_seconds": 300,
  "reason": "UDP port 443 attack across the customer allocation"
}
```

The existing prefix bounds are the explicit opt-in: this request needs
`guardrails.dst_prefix_minlen: 22` and an appropriate maximum. IPv6 uses
`dst_prefix_minlen_v6` and `dst_prefix_maxlen_v6`; for example an owned
`2001:db8:1234::/48` needs a minimum no greater than 48. Defaults remain
IPv4 `/32` and IPv6 `/128`. Detector prefix events additionally need
`guardrails.allow_detector_prefix` and a source allowlist entry; RTBH remains
host-only.

These bounds apply to new admissions. Previously admitted CIDRs retain their
saved scope after a restart with tighter bounds, subject to fresh ownership and
safelist checks. Withdraw broad rules and drain their pending withdrawals before
tightening bounds or returning to host-only operation.

A CIDR must fit within one configured customer prefix, with no conflicting
customer ownership inside it. Partial ownership and coverage assembled from
several smaller prefixes are refused. A single destination address instead may
belong to no customer: preview returns a warning naming the address, creation
still succeeds with `customer_id: null`, and its audit entry records
`destination_owned: false`. Owned destination rules, including detector rules,
record `destination_owned: true`; source-only VPN rules omit it. No service is
inferred from its first address. Any
stored safelist overlap refuses the whole rule, even when the
protected entry is a single host inside the destination. A failed
safety lookup fails admission before any speaker add. Adding a safelist entry
later requests durable withdrawal of the entire affected owned rule; it does
not generate narrower replacement rules. Repair applies fresh safety checks.

Destination host bits are invalid: `203.0.113.10/22` returns `400` with a
suggestion to use `203.0.112.0/22`; it never silently widens the target. Invalid
lengths and malformed CIDRs also return `400`. Accepted CIDR target text is
canonical in `dst_prefix`; non-host CIDRs are also canonical in `victim_ip`.
Explicit `/32` and `/128` targets normalize to a bare canonical host in
`victim_ip`, so equivalent host and CIDR spellings share duplicate detection.
A bare IP is stored canonical too: IPv6 lowercase and zero-compressed. An
IPv4-mapped IPv6 destination (`::ffff:203.0.113.10`) is refused with `400`
naming the IPv4 form to use, here, in the preview and for a blackhole: as IPv6
its rule would match no IPv4 traffic, and converting it would create a rule
the operator did not type.

A subnet remains one precisely scoped rule. All protocol, port, source-match,
capability, TTL, quota, dry-run and authorization checks still apply. Quotas
count rules, not addresses; a policing rate applies to the matching flow across
the destination, not an independent allowance for each address. The dashboard
shows the complete match and requested expiry before creation. Local acceptance
or read-back does not prove router enforcement. Routers order FlowSpec rules by
[RFC 8955](https://www.rfc-editor.org/rfc/rfc8955#section-5.1) precedence: when
a CIDR rule and a more-specific host rule both match a packet, the host rule's
action applies.

Mitigation filtering uses the exact canonical `victim_ip`; a CIDR does not
match its hosts or other overlapping prefixes. The dashboard links CIDR targets
to their mitigation details. IP history remains a host-only view. Use
[`mitigation_id` incident reports](#generate-incident-report) for the exact CIDR.
Drain these rules and pending withdrawals before downgrading to a controller
without the same safety checks.

#### Source-prefix matches

Manual discard, police and VPN `mark` rules may include `src_prefix`, for example
`"198.51.100.99/24"` for an IPv4 victim, or `"2001:db8:1::/64"` for IPv6.
The response echoes the canonical network (`"198.51.100.0/24"` in the first
example), and mitigation list/detail responses expose `src_prefix: null` when
absent. The source and victim must have the same address family. Invalid CIDRs
are refused. The global manual endpoint requires `victim_ip` to select a
destination permitted by [destination CIDR admission](#destination-cidrs).
Destination-less rules use the separate opt-in [VPN source-only operation](#vpn-flowspec-admission). An explicit `/0` matches all sources and has its own rule
identity; omit the field to leave the source component absent.

Set `guardrails.allow_src_prefix_match: true` before use. Otherwise creation
returns `422` before saving intent or calling the speaker, in either operation
mode. Source prefixes alone support every existing protocol selector. Adding
source ports, fragments or packet length keeps their UDP requirements below.
Blackholes refuse `src_prefix`. This manual match does not select a scrubber or
change the action to redirect; the supported actions remain discard, police
and VPN `mark`.

The encodings follow [RFC 8955 section 4.2.2.2](https://www.rfc-editor.org/rfc/rfc8955.html#section-4.2.2.2)
and [RFC 8956 section 3.2](https://www.rfc-editor.org/rfc/rfc8956.html#section-3.2),
with IPv6 offset zero only. Both speakers expose `flowspec_match.source_prefix`;
speaker acceptance does not prove router installation or filtering. Sources may
be spoofed, so this field is chosen manually and is not derived from detector
samples. Follow the [downgrade procedure](../how-to/upgrading.md#source-prefix-matches-and-downgrade)
before running an older controller against these rules.

Older controllers may ignore unknown request fields. Clients must confirm
`speaker.capabilities.flowspec_match.source_prefix: true` from authenticated
health detail before submitting a source selector. The dashboard checks this
for each source-prefix creation and refuses if the read fails or support is
missing. Upgrade the controller before using a newer dashboard's source form.

#### Amplification matches

`src_ports`, `fragment` and `packet_length` narrow a FlowSpec rule to one part
of a reflection attack ([ADR 028](../adr/028-amplification-matches.md)). They
pass the same checks as `udp_amplification` playbook rules, in `dry-run` and
`enforced` modes alike, before anything is saved:

- All three need `"protocol": "udp"`.
- `src_ports` and `fragment` never share a rule: port matches never match a
  non-first fragment.
- `packet_length` needs `src_ports`, and `min` must be above the IP plus UDP
  header (28 bytes for IPv4, 48 for IPv6) with `min <= max <= 65535`.
- `src_ports` is capped by `guardrails.max_ports` separately from `dst_ports`.
  Duplicate ports count once.
- `fragment` needs `guardrails.allow_fragment_match: true`, and `packet_length`
  needs `guardrails.allow_packet_length_match: true`.

A refusal returns `422` with the reason, for example
`{"code": "fragment_match_not_allowed", "error": "guardrail violation: fragment matching not allowed (guardrails.allow_fragment_match=false)"}`,
and increments `prefixd_guardrail_rejections_total` with `reason`
`InvalidMatch`, `TooManySourcePorts`, `FragmentMatchNotAllowed` or
`PacketLengthMatchNotAllowed`. A component the selected speaker cannot encode
returns `400` (`the selected speaker cannot encode the source port match`).
Both bundled speakers encode all three; router support varies, so qualify your
platform ([vendor matrix](vendors.md)). The response echoes the canonical form:

```json
{
  "reason": "NTP and CLDAP reflection",
  "victim_ip": "203.0.113.10",
  "protocol": "udp",
  "src_ports": [389, 123, 123],
  "action": "discard",
  "ttl_seconds": 300
}
```

returns `201` with `"src_ports": [123, 389]`, `"fragment": null` and
`"packet_length": null`. A blackhole takes none of these fields; sending one
returns `400`.

#### TCP flags matches

`tcp_flags` matches the TCP flags byte
([RFC 8955 type 9](https://www.rfc-editor.org/rfc/rfc8955.html#section-4.2.2.9)).
It is one conjunction: every flag in `set` is set and every flag in `not_set`
is clear. Other flags are not constrained. Flag names are `fin`, `syn`, `rst`,
`psh`, `ack`, `urg`, `ece` and `cwr`. For example, `{"set": ["syn", "ack"]}`
matches SYN-ACK segments, and `{"set": ["syn"], "not_set": ["ack"]}` matches
connection-opening SYNs.

- The rule needs `"protocol": "tcp"`; any other protocol, including `"any"`,
  is refused.
- At least one flag is required, and no flag may appear in both lists. Unknown
  flag names and unknown keys are refused with `422`.
- Lists are stored in bit order without duplicates, so equivalent spellings are
  one rule identity.
- `guardrails.allow_tcp_flags_match: true` is required. Otherwise preview and
  creation return `422` before saving intent or calling the speaker, in either
  operation mode, and creation increments `prefixd_guardrail_rejections_total`
  with `reason` `TcpFlagsMatchNotAllowed`. Invariant failures also return
  `422`, counted under `reason` `InvalidMatch`.

TCP flags combine with `src_prefix` and `dst_ports`, and are available on
manual discard, police and VPN `mark` rules. Blackholes and scrubber diversions
refuse them with `400`; a diversion's return leg never takes flags from the
request. Both bundled speakers encode them and report
`flowspec_match.tcp_flags`; a speaker that cannot encode the component returns
`400`. The `set` flags form one bitmask term with the match bit, and each
`not_set` flag is its own negated term, ANDed. A local speaker rule with a
type 9 component in any other form fails the inventory read; it is never
treated as a prefixd rule. Speaker acceptance does not prove router
installation; qualify your platform first.

#### ICMP type and code matches

`icmp_type` ([RFC 8955 type 7](https://www.rfc-editor.org/rfc/rfc8955.html#section-4.2.2.7))
and `icmp_code` ([RFC 8955 type 8](https://www.rfc-editor.org/rfc/rfc8955.html#section-4.2.2.8))
match one exact ICMP type or code value from 0 through 255. Zero is a value:
`icmp_type: 0` differs from no type, and `icmp_type: 8, icmp_code: 0` differs
from `icmp_type: 8` alone.

- `icmp_code` requires `icmp_type`; `icmp_type` alone matches every code.
- Values require `"protocol": "icmp"` on IPv4 (protocol 1) or `"protocol":
  "icmpv6"` on IPv6 (protocol 58). Any other protocol or address family is
  refused.
- Neither field can share a rule with `dst_ports`, `src_ports`, `tcp_flags`,
  `fragment` or `packet_length`. `src_prefix` is allowed and matches normally.
- `guardrails.allow_icmp_type_code_match: true` is required. Otherwise preview
  and creation return `422` with code `icmp_type_code_match_not_allowed` before
  saving intent or calling the speaker, in either operation mode, and creation
  increments `prefixd_guardrail_rejections_total` with `reason`
  `IcmpTypeCodeMatchNotAllowed`. Invariant failures return `422` with code
  `invalid_match`, counted under `reason` `InvalidMatch`.
- Values outside 0-255, non-integers and malformed JSON are refused before
  persistence or speaker RPC.

The fields are available on manual discard, police, VPN `mark` and source-only
rules. Blackholes and scrubber diversions refuse them with `400`; a diversion's
return leg never takes them from the request. Detector reports and playbooks
cannot set them, and an event body carrying `icmp_type` or `icmp_code` behaves as
before. Both bundled speakers encode the components and report
`flowspec_match.icmp_type` and `flowspec_match.icmp_code`; a speaker that cannot
encode either returns `400`. rustbgpd renders an exact value on read-back as
`==N`, and GoBGP carries one equality item; a local rule with a type 7 or 8
component in any other form fails the inventory read and is never treated as a
prefixd rule. Speaker acceptance does not prove router installation; qualify
your platform first. Older controllers ignore unknown request fields in the
generic manual FlowSpec path, so a client must confirm authenticated
`speaker.capabilities.flowspec_match.icmp_type` and `icmp_code` before sending
either field. Follow the
[downgrade procedure](../how-to/upgrading.md#icmp-type-and-code-matches-and-downgrade)
before running an older controller against these rules.

**Response (201 Created):**

Returns the full mitigation object (same shape as [Get Mitigation](#get-mitigation)).
The desired row is committed before speaker mutation. Ordinary successful creation
and dry-run retain `201 Created`. If the speaker call fails or times out after
that commit, the response is `202 Accepted`, includes the same mitigation ID,
and adds `"announcement_outcome": "unconfirmed"`. Intent remains Active for
reconciliation and cleanup; do not blindly recreate it. This outcome belongs to
the creation request and is not stored or returned by later GET/list requests.
Neither Active status nor omission of the outcome proves router enforcement.
If the deadline passes during persistence, enforced creation retains the saved
intent and returns the same `202`/`unconfirmed` outcome without attempting an
announcement. Expiry cleanup retires it; reconciliation also rechecks expiry
after awaited reads before attempting a repair. This prevents starting a new RPC
after observed expiry. The expiry is checked again before every attempt, and an
attempt still waiting at the expiry is canceled. Canceling cannot recall an add
the speaker has already received, and nothing enforces an unleased rule's TTL
while the controller is stopped.

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | Invalid request (bad IP, invalid protocol or protocol/address-family mismatch, missing/zero/inexact police rate, discard with a rate, a match component the speaker cannot encode, blackhole confirmation mismatch or match fields, an unknown field or provider in a blackhole request, etc.) |
| 401 | Authentication required |
| 403 | A blackhole was requested without the Admin role, including by an operator or ingest token |
| 409 | Scope already has an active canonical owner or pending withdrawal, or an untracked local route holds a blackhole's prefix, or another injection owner, or none, holds a FlowSpec rule's match |
| 422 | Guardrail rejection (safelist, quotas, new mitigation rate, prefix length, amplification and ICMP match invariants and opt-ins, blackhole disabled, victim, TTL and quota checks, etc.) |
| 500 | Database work timed out before commit (nothing was saved or sent), or retiring a saved mitigation failed after an ownership refusal (the error names it); refresh the mitigation and audit before retrying |
| 503 | `creation_unknown`: the database did not confirm the save, so the mitigation may exist and be active. Look for it in the mitigations and the audit log before you retry. `standby` and `fence_lost`: see [standby](#standby-controller) |

A rustbgpd ownership refusal includes `owner_mismatch`, `key_unowned` or
`unspecified` in the `409` error text and the new row's local retirement audit
reason. The route at the speaker is untouched; prefixd never retries the add
without its lease. See
[speaker ownership refusals](speaker-backends.md#blackhole-lifecycle-and-reconciliation).

Manual FlowSpec, VPN destination and source-only creation share one five-second
database budget after taking the lifecycle lock. Ownership and safelist reads,
active quota and new-mitigation rate counts, and admission preparation all
spend it. A timeout before the admission commit returns `500`, saves no
mitigation, writes no audit and sends nothing to the speaker. A database
timeout is never reported as a quota or safelist refusal and does not
increment guardrail rejection metrics. After the admission commit, a later
database failure returns `500` with the ID of the mitigation that was saved and
may be active. Refresh that mitigation and its audit before retrying; do not
assume nothing was saved.
A lost commit acknowledgment returns `503` with code `creation_unknown`, without
claiming whether the row was kept. Waiting for the lifecycle lock, COMMIT and speaker calls are outside
this budget. The read-only preview keeps its own five-second deadline; detector
bans share the five-second lifecycle budget described under
[`POST /v1/events`](#ingest-attack-event).

Canonical ownership ignores equivalent IPv6 spelling and duplicate destination
ports. A duplicate manual request is rejected before speaker mutation, preserving
the original rule, action and TTL. Detector events extend a single existing owner;
ambiguous legacy ownership is rejected before consuming the external event ID.

#### Manual blackhole

With a VPN default scope, `GET /v1/config/settings` includes
`settings.blackhole.warning` for the dashboard confirmation. Manual creation
returns the same `blackhole.warning` for local and provider blackholes.
Both omit the field with a global default. The warning does not block creation:

This blackhole goes into the global routing table and may not stop traffic in a VRF unless the router imports the route into that VRF.

`"action": "blackhole"` requests a remotely triggered blackhole (RTBH) host
route ([ADR 027](../adr/027-blackhole-mitigations.md)). It drops **all**
traffic to the victim, including legitimate traffic, so it has stricter rules
than FlowSpec:

- **Admin only.** Operator and Viewer sessions, operator tokens and ingest
  tokens get `403`; an Admin session or an admin token is required. The role is
  checked before anything else.
- **Typed confirmation.** `confirm_victim_ip` must equal `victim_ip` exactly,
  character for character, and `reason` must be nonempty. Otherwise the request
  returns `400` without saving a row or audit entry.
- **Host route only.** Omit `protocol` (or send `"any"` or `""`),
  `dst_ports`, `src_prefix`, `src_ports`, `fragment`, `packet_length`, `tcp_flags`,
  `icmp_type`, `icmp_code`, `rate_bps` and `expires_at_cap`; any of them returns
  `400`. The
  route is the victim's `/32` or `/128`.
- **Guardrails.** `blackhole.enabled` must be true, the victim must be owned in
  inventory and pass the [blackhole victim checks](configuration.md#blackhole),
  and the TTL must be nonzero and at most `blackhole.max_ttl_seconds`. These
  return `422`, as do the blackhole quotas.
- **Conflicts.** `409` when the victim already has a live blackhole, has a
  pending blackhole withdrawal, or (in enforced mode) the speaker holds a local
  route at the prefix that prefixd does not own.

```json
{
  "reason": "Volumetric attack saturating transit",
  "victim_ip": "203.0.113.10",
  "confirm_victim_ip": "203.0.113.10",
  "action": "blackhole",
  "ttl_seconds": 600
}
```

Dry-run saves and audits the blackhole and sends nothing. Enforced mode saves
it, rechecks the safelist and adds the route; the same `201`/`202`
`announcement_outcome` rules apply as above. Manual blackhole creation gets the
same five-second database budget with one second reserved for the post-add
audit. A failed post-admission safelist read sends nothing and returns `202`
with `"announcement_outcome": "unconfirmed"` and the saved mitigation. If that
audit write fails after an accepted add, the route and saved intent stand, the
response remains `201`, and the controller logs that the add was accepted but
its audit was not confirmed. A failed local retirement after an owner-mismatch
refusal returns `500` with the mitigation ID; check the mitigation and audit
before retrying. Without `blackhole.leased`, a manual blackhole is unleased: it
stays on the speaker if prefixd stops, until prefixd returns and expires it or
an Admin deletes it on the speaker. With
[leased blackholes](configuration.md#leased-blackholes) the speaker removes it
within one lease, and a route held by another injection owner, or by none,
returns `409` with nothing added. The response carries the saved route:

```json
{
  "action_type": "blackhole",
  "dst_prefix": "203.0.113.10/32",
  "protocol": null,
  "dst_ports": [],
  "blackhole": {
    "next_hop": "192.0.2.66",
    "communities": ["64496:666", "65535:666"],
    "large_communities": []
  }
}
```

A field that prefixd does not know returns `400` and is named, so that a misspelled
`upstreams` cannot create a local blackhole.

##### Blackhole at transit providers

`upstreams` names [transit providers](configuration.md#transit-providers) from the
configuration. It asks your edge router to pass the route to them, so that they drop
all traffic to the victim: the address is then offline for everyone behind these
providers. prefixd does not confirm the drop. Everything about a manual blackhole above applies, and also:

- **At most one hour.** On creation and change, `ttl_seconds` can be at most 3600,
  or `blackhole.max_ttl_seconds` if that is lower. Otherwise `422`
  `ttl_out_of_bounds`.
- **Every provider must accept the address.** The victim must be owned in
  inventory and inside `prefixes` of each selected provider. Otherwise `422`,
  which names the provider.
- **Untested providers need a confirmation.** `confirm_untested_providers` must
  list exactly the selected providers without a `tested_ipv4` or `tested_ipv6`
  date for the victim's address family. Otherwise the answer is `400`
  `untested_provider_confirmation_required`, and `details.providers` has the
  names to confirm. It is empty when there is nothing to confirm.
- An unknown name or one listed twice returns `400`.

```json
{
  "reason": "Transit link is full",
  "victim_ip": "203.0.113.10",
  "confirm_victim_ip": "203.0.113.10",
  "action": "blackhole",
  "ttl_seconds": 1800,
  "upstreams": ["transit-a", "transit-b"],
  "confirm_untested_providers": ["transit-b"]
}
```

The answer, the [mitigation detail](#get-mitigation) and the created or updated
WebSocket message have a line for every configured provider, as long as the rule is live and
belongs to this controller's POP. The [withdraw](#withdraw-mitigation) answer lists only
the selected ones, with the `warning` of the end. The [list](#list-mitigations) and the
[IP history](#ip-history) list the selected ones without `state` and `warning`. The
answers of [bulk withdraw](#bulk-withdraw-mitigations) and the
[safelist](#add-to-safelist) have only IDs: read the detail for the warning. The field is
absent for a local blackhole:

```json
{
  "upstreams": [
    { "name": "transit-a", "selected": true, "state": "sent_to_edge_router",
      "warning": "Drop not confirmed." },
    { "name": "transit-b", "selected": true, "state": "waiting_for_session" },
    { "name": "transit-c", "selected": false, "state": "not_selected",
      "warning": "The attack can still fill this link." }
  ]
}
```

| `state` | Meaning |
| --- | --- |
| `sent_to_edge_router` | In the last reconciliation pass the speaker held exactly the saved route, and every edge router of the provider was Established and committed |
| `waiting_for_session` | The speaker held the route and at least one edge router of the provider was not Established. Nothing else was wrong |
| `unknown` | Everything else. `warning` gives the reason: not checked since the last change of the rule, a controller in standby, a failed check, a missing or different route, an edge router that was not sent the route, is no peer or shares its link-local address with another peer, or a changed provider |
| `not_selected` | The request left this provider out |

`unknown` wins over `waiting_for_session`, which wins over `sent_to_edge_router`. A new
rule is `unknown` until the next pass has checked it. A route that a pass had to add
again is `unknown` until the pass after it. A standby controller checks nothing, so there
it is always `unknown`. `state` is absent for a dry-run rule, for a rule of another POP and
after the end. No state proves that a router installed the route, or that a provider got it
or drops anything; see
[what each line means](../how-to/transit-blackhole.md#what-each-line-means).

`warning` also says when the address is no longer in inventory or in the provider's
`prefixes`; the rule stays until its end. After the end, it names each edge router that
was not connected at that moment and may still have the route, or says that prefixd
could not check them. It always says so for an enforced rule that ended while prefixd ran
in dry-run mode. No warning is no proof that the route is gone: a broken connection
can look connected for one [hold time](../how-to/transit-blackhole.md#after-it-ended). The text can change; use `state` in programs.

`selected` is the saved request. Compare the names with your request. The markers of the
providers are internal: no answer shows them, also not `blackhole.large_communities`.

An Admin can add providers or set a later end on a live rule with
[Change Upstream Blackhole](#change-upstream-blackhole); the same provider,
confirmation and TTL rules apply. A provider cannot be removed one at a time.

Only a withdrawal, the safelist or the end stops such a blackhole. A
detector ban on it is [`covered`](#event-outcomes) and changes neither its end nor
anything else. This applies to a ban whose playbook asks for a blackhole of this address.
A playbook step that drops or limits a port still makes its own FlowSpec rule next to the
blackhole. A detector unban answers [`rule_kept`](#event-outcomes).

`blackhole` is present only on blackholes, in every mitigation response and
WebSocket message. It is the next hop and communities frozen at admission, not
evidence that a router installed or enforces the route. Withdraw a blackhole
with the ordinary [withdraw](#withdraw-mitigation) and
[bulk withdraw](#bulk-withdraw-mitigations) endpoints.

### Extend FlowSpec Lifetime

```http
POST /v1/mitigations/{id}/extend
Content-Type: application/json

{"ttl_seconds":600,"reason":"Attack continues; retain the existing filter"}
```

Requires Operator or Admin access. `reason` must contain non-whitespace text and
fit within 1,024 UTF-8 bytes without NUL; the actor comes from authentication.
Unknown fields are refused. `ttl_seconds` must be positive and within the current effective TTL
bounds, including when `guardrails.require_ttl` is false. It means remaining
lifetime from the database update time, **not** seconds added to the old expiry.
The update is monotonic: an already sufficient expiry returns `extended: false`
without changing `updated_at` or writing an extension audit entry. A reason is
still required for that check. An operator extension is not capped by the attack
age. A true extension clears a deferred unban hold from
`timers.unban_hold_seconds` and writes an `unban_deferral_cleared` audit entry;
an unchanged horizon leaves the deferral in place. A pending withdrawal refuses
the request.

**Response (200):**

```json
{
  "extended": true,
  "previous_expires_at": "2026-10-23T12:02:00Z",
  "mitigation": {
    "mitigation_id": "550e8400-e29b-41d4-a716-446655440000",
    "expires_at": "2026-10-23T12:10:00Z"
  }
}
```

The nested `mitigation` is the complete ordinary mitigation response; only
relevant fields are shown above. Extension updates expiry and revision atomically
with an `extend` audit entry containing authenticated actor, reason, requested
TTL and exact old/new expiry. It preserves the original creation reason and
triggering/last event IDs, action/rate, injection owner, destination/source and
all selectors. It creates no mitigation or quota slot, charges no new-rule rate,
and sends no speaker add, withdrawal or lease renewal RPC.

Only unexpired `active` or `escalated` ordinary discard/police intent on this POP,
with enforced origin and a current enforced controller, is eligible. Detector-
created rules are eligible too: “manual” describes the operator action.
Pending, expired, withdrawn, blackhole, unknown-origin, simulated and foreign
rules are refused. A pending withdrawal, changed revision, ambiguous ledger
owner, changed speaker binding or lost controller fence also refuses the request.

Current inventory must positively attribute the whole destination to the saved
customer; a saved service must still agree. If the saved service ID was renamed
or removed, operator extension returns `409` even when automatic renewal can
continue. Unknown or unattributed legacy host
rows cannot be extended. Current safelists, prefix bounds, ports, match opt-ins
and speaker match support are checked afresh because extension creates longer
exposure. Tightening an opt-in can therefore refuse extension of a saved rule,
even where ordinary reconciliation retains its original admitted match. The
creation-only `expires_at_cap` is not a permanent ceiling on later extension.

When `guardrails.max_lifetime_seconds` is configured, an extension that would
increase the horizon beyond original `created_at` plus that limit is refused with
422 (`LifetimeCapExceeded`). The repository checks the actual saved horizon and
rolls expiry and audit back together on refusal. The same total cap applies to
new ordinary FlowSpec admissions and detector refreshes. An unchanged horizon
remains a no-op even if an older row already exceeds a newly configured limit;
the controller never shortens existing expiry retroactively. Omitted means no
total-lifetime cap. Blackhole policy is separate.

| Status | Meaning |
| --- | --- |
| 200 | Extension saved, or explicit unchanged horizon |
| 400 / 422 | Invalid reason/body, or current TTL/match/safelist policy refused |
| 401 / 403 | Authentication or Operator access required |
| 404 | No such mitigation |
| 409 | Ineligible state, ownership/binding changed, or withdrawal pending |
| 500 / 503 | Outcome unavailable or controller standby; refresh mitigation and audit before retry |

Transport or commit errors can leave the result unknown to the caller. Refresh
the mitigation and audit before retrying; do not assume the expiry stayed
unchanged. A successful response is saved desired intent, not proof of speaker
retention, export or router enforcement. Expiry still requires a running
controller. See the [operator workflow](../how-to/extending-mitigations.md).

Lifetime extension has five seconds from queuing for the lifecycle lock through
preparing the atomic expiry and audit update. Pool acquisition and reads count
against the same budget. Each read uses a read-only transaction with a server
statement deadline that preserves any shorter server limit. If time runs out
before commit, the transaction rolls back. The controller waits for the commit
reply outside this budget. A lost reply does not prove that the update failed.

### Change Upstream Blackhole

```http
POST /v1/mitigations/{id}/upstreams
Authorization: Bearer <token>
Content-Type: application/json
```

An Admin adds providers to a live [blackhole at transit
providers](#blackhole-at-transit-providers), sets a later end, or both, without
withdrawing the rule. The rule keeps its ID, key, injection owner, frozen next
hop, standard communities and creator admission audit. The speaker replaces the
route under the same key and owner; nothing is deleted first. Providers cannot be
removed one at a time: withdraw the whole rule to remove one. A paused
[automation](#automation-pause) does not stop this Admin action.

**Request:**

```json
{
  "upstreams": ["transit-b"],
  "ttl_seconds": 900,
  "expected_updated_at": "2026-12-25T12:00:00.123456Z",
  "reason": "Transit link full",
  "confirm_untested_providers": []
}
```

**Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `upstreams` | array | yes | Provider names to add, never a replacement. `[]` changes only the end. A name already on the rule is a no-op; an unknown or duplicate name returns `400`. Names come from [transit providers](configuration.md#transit-providers) |
| `ttl_seconds` | integer | conditional | New remaining lifetime from the update time, not seconds added. Required to add the first provider to a local rule, where it replaces the end even when earlier. Otherwise optional, and the new end must be later than the current `expires_at`; an equal end is unchanged and an earlier end returns `422`. Zero or above `min(blackhole.max_ttl_seconds, 3600)` returns `422`. Ignores `guardrails.max_lifetime_seconds` and open attack age |
| `expected_updated_at` | RFC 3339 timestamp | yes | Exact `updated_at` from the current mitigation detail. Compared at microsecond precision; a stale value returns `409`. Copy it from the detail response instead of a rounded browser `Date` |
| `reason` | string | yes | Nonblank reason for the audit entry, up to 1,024 UTF-8 bytes without NUL. Invalid text returns `400` |
| `confirm_untested_providers` | array | no | Defaults to `[]`. Exactly the names being added that have no `tested_ipv4` or `tested_ipv6` date for the victim's address family, in any order. Names already on the rule are not confirmed again |

Unknown fields return `400`. A missing or different untested-provider confirmation
returns `400` `untested_provider_confirmation_required`; `details.providers`
lists the sorted untested names for this victim's family.

**Behavior:**

- **Checks.** Under the lifecycle lock, the controller rechecks the safelist,
  victim ownership and inventory, and every selected and added provider's
  `prefixes` for the whole rule. Safelist, lost ownership, lost prefix or failed
  inventory checks return `422` and change nothing. A provider already on the
  rule that is gone from configuration or whose stored marker differs returns
  `409` with the instruction to withdraw the rule, also for an end-only change.
  A down edge-router session does not refuse the change.
- **No new admission.** The change consumes no blackhole quota or creation-rate
  slot, admits no new rule and derives no new next hop from current
  configuration. Markers are appended only for added providers.
- **Waiting unban.** A real change clears `deferred_by` and writes an
  `unban_deferral_cleared` audit entry with the change audit. The audit records
  the Admin, reason, old and new provider names and ends; it names no marker.
  Adding a provider alone leaves the end unchanged.
- **Unchanged request.** Existing provider names with no new end return `200`
  with no write, audit, WebSocket message or speaker call.
- **Durability.** The new intent is saved before the speaker call. A confirmed
  local add returns `200` with the new `updated_at` and, for a rule with
  providers, `upstreams` lines. If the save succeeded but the add was not
  confirmed, the answer is `202` with `"announcement_outcome": "unconfirmed"`.
  The controller retries automatically while the rule is live. Check `status` and
  `expires_at`: a safelist withdrawal or expiry before the add also returns
  `202`, but prefixd does not add an ended rule again. Neither answer proves
  delivery.
- **WebSocket.** The active controller sends `mitigation_updated` for a live
  change or `mitigation_withdrawn` for a completed safelist withdrawal. Expiry
  sends its own event when it completes. The request's `announcement_outcome`,
  markers and provider community lists are not part of these messages.
- **Version and retry.** `updated_at` strictly increases on a real change. If
  the reply to the database COMMIT is lost, the answer is `503`
  `creation_unknown` and the change may exist. Read the mitigation and its audit
  before retrying. A retry with the old `expected_updated_at` returns `409`, so
  a repeated change cannot apply twice.

**Response:** A mitigation object. Use [Get Mitigation](#get-mitigation)
for export evidence and pending withdrawal details.

| Status | Meaning |
|--------|---------|
| 200 | Change saved and add accepted locally, or request unchanged; full mitigation body |
| 202 | Change saved, speaker add not confirmed (`announcement_outcome: "unconfirmed"`); same body |
| 400 | Malformed or invalid request body, unknown field, unknown or duplicate provider, invalid reason, or wrong `confirm_untested_providers` (`untested_provider_confirmation_required`, `details.providers`) |
| 401 | Authentication required |
| 403 | Caller is not an Admin, including Operator, Viewer and ingest tokens; Operator may [withdraw](#withdraw-mitigation) instead |
| 404 | No such mitigation |
| 409 | Stale `expected_updated_at`, wrong POP, not a live enforced leased blackhole, pending withdrawal, changed customer, route or lease ownership conflict, speaker binding conflict, or a selected provider removed or given a different marker |
| 422 | Missing first TTL or zero TTL (`ttl_required`), over-cap TTL (`ttl_out_of_bounds`), disallowed earlier end, safelist overlap, victim not owned in inventory or provider prefix mismatch |
| 503 | Standby, lost fence, storage unavailable or unknown COMMIT (`creation_unknown`). Read the mitigation and audit before retrying |

### Get Mitigation

```http
GET /v1/mitigations/{id}
```

**Response:** Same as list item, including the `correlation` field when present and
`withdrawal_pending` while a durable deletion has not completed.

`policy_decision` explains the original selection, including dry-run and
blackhole admissions. An extension, a playbook reload or a withdrawal does
not change it. The top-level `reason` can change on withdrawal.

```json
{
  "policy_decision": {
    "status": "recorded",
    "version": "v1",
    "selection": {
      "playbook": "udp_flood_police",
      "step_index": 0,
      "rule_index": null,
      "chunk_index": 0,
      "original_vector": "udp_amplification",
      "effective_vector": "udp_flood",
      "fallback_reason": "no_reflector_ports",
      "matched": {
        "source": "fastnetmon",
        "customer_id": "cust_example",
        "bps": {"minimum": 5000000000, "actual": 7200000000}
      }
    },
    "reason": "udp_amplification fell back to udp_flood: no reflector source ports",
    "correlation": {"status": "disabled"}
  }
}
```

Indices start at zero. The engine runs the first step. `rule_index` is the
position in `rules`, or `null` for a single action. `chunk_index` identifies
the port group before ranking, not the order of admission. For prefix
reflector rules it counts fixed library groups, including skipped groups.
`fallback_reason` is `null`, `no_matching_playbook` or `no_reflector_ports`.
`matched` lists the playbook's `source`, `customer_id`, `service_id`, `min_pps`
and `min_bps` [matchers](configuration.md#match-criteria) with the event's
measured `pps` and `bps`. It holds only the matchers the playbook sets and is
absent when it sets none.

With correlation enabled, `policy_decision.correlation` has `status: "recorded"`,
`min_sources`, `confidence_threshold`, `gate_playbook`, `signal_group_id`,
`derived_confidence`, `source_count`, `contributing_sources` and
`explanation`. These are the thresholds and evidence at admission, not a fresh
evaluation. The gate uses the correlation override of `selection.playbook`,
after any fallback. `gate_playbook` names that playbook when its override sets
`min_sources` or `confidence_threshold`. It is `null` when neither threshold
is overridden and both come from the global settings.
`contributing_sources` and the explanation name at most eight sources, first
seen first; `source_count` counts them all. A group can remain corroborated
after confidence falls below the threshold, but only for the playbook it
passed under and only while its policy and effective correlation settings
remain unchanged.

The separate top-level `correlation` object includes these fields when
available. Older mitigations have no recorded explanation:

| Field | Type | Description |
|-------|------|-------------|
| `signal_group_id` | UUID | Signal group that triggered this mitigation |
| `derived_confidence` | float | Weighted average confidence from contributing events |
| `source_count` | integer | Number of distinct detection sources |
| `corroboration_met` | boolean | Whether corroboration threshold was met |
| `contributing_sources` | array | List of source names that contributed |
| `explanation` | string | Human-readable explanation of the correlation decision |

Active (or escalated) blackholes and FlowSpec rules, excluding those recorded
as dry-run, also carry `export_evidence`: per-peer
export from the last reconciliation pass
([export evidence](speaker-backends.md#export-evidence)). An untagged legacy
`origin_mode: null` remains unknown; an actual export observation is separate
evidence and does not recover its admission mode. Export evidence is absent
from list responses, mitigations recorded as dry-run and terminal rows. The request
reads the controller's snapshot and never calls the speaker.

```json
"export_evidence": {
  "status": "observed",
  "historical": false,
  "observed_at": "2026-10-20T12:00:00Z",
  "peers": [
    {"peer_address": "192.0.2.10", "disposition": "committed", "reason": "",
     "explain_code": "", "detail": "in the peer's Adj-RIB-Out", "advertised_path_id": 0},
    {"peer_address": "192.0.2.11", "disposition": "withheld", "reason": "export_policy",
     "explain_code": "policy_denied", "detail": "export policy \"rtbh-out\" denied this route",
     "advertised_path_id": 0}
  ],
  "not_established_peers": [{"peer_address": "192.0.2.12", "state": "active"}],
  "counts": {"committed": 1, "withheld": 1, "pending": 0},
  "warning": null,
  "error": null
}
```

| Field | Meaning |
|-------|---------|
| `status` | `observed` (read to the last page), `no_local_route` (the speaker holds no local route at the key), `error` (the read failed or was partial: current export unknown), `unsupported` (GoBGP) or `not_observed` (no pass has read it yet) |
| `historical` | `true` when retained evidence predates the controller's last loss of ownership, including after ownership returns. Only a fresh complete read makes that route current again; this is independent of `status` |
| `observed_at` | Controller time of the last successful export read for this rule, or `null` until one succeeds. Never the time of a failed attempt. |
| `peers` | One row per Established peer. `disposition` is `committed` (in that peer's Adj-RIB-Out, not proof of receipt, installation or enforcement), `withheld` or `pending`; `reason` and `explain_code` are rustbgpd's bounded codes and `detail` its unstable text |
| `not_established_peers` | Configured peers without an Established session, which were sent nothing. Addressed membership comes from the complete export walk even when the separate session read fails; `state` is a nullable FSM state enriched from a matching non-Established session. A successful session read also supplies unbound `interface:*` neighbors absent from the export roster. Absent local routes use the separate session snapshot when available; `null` means membership was not observed |
| `counts` | Current peer rows by disposition; zero on a failed refresh unless displaying historical counts |
| `warning` | Present when an observed route is committed to no Established peer: a bounded `reason` (`no_established_peer`, `export_policy`, `family_suppressed`, `family_not_negotiated`, `not_selected`, `outbound_prefix_limit`, `exact_export_rejected`, `export_rule`, `pending`, `selection_deferred`, `mixed` or `other`) and a `message`. `export_policy` means a speaker export policy denied the route. `selection_deferred` means every Established peer is pending because the speaker holds the route from selection after its restart; prefixd's own blackholes and FlowSpec rules bypass that hold on supported rustbgpd releases, so the reason is not expected for them; other or mixed pending reasons are `pending`. With `status` `error`, it is the last complete read's warning, not current export |
| `error` | The read error when `status` is `error` |

For both blackholes and FlowSpec, a failed refresh keeps the last successful
read's peer rows, session observations, warning and timestamp. If a
refresh after loss of controller ownership fails, either kind retains the
historical peer rows, counts,
session observations and original timestamp with `historical: true` and
`status: "error"`. These rows do not establish current export. A successful
`no_local_route` read is a fresh observation and clears those old peer rows.
An in-flight observation spanning ownership loss is discarded, even if the
controller regains ownership before the RPC returns. HTTP reads never refresh
the snapshot themselves.

### Withdraw Mitigation

```http
POST /v1/mitigations/{id}/withdraw
Authorization: Bearer <token>
Content-Type: application/json
```

**Request:**

```json
{
  "operator_id": "jsmith",
  "reason": "false positive"
}
```

`reason` is required: non-whitespace text of at most 1,024 UTF-8 bytes. A blank
or overlong reason returns `400` with a withdrawal error body: code
`invalid_reason`, `"withdrawal": "not_saved"`, and
`"error": "invalid request: reason must contain text and be at most 1024 UTF-8 bytes"`.
A reason with a NUL character returns `400` with code `validation_failed`,
`"withdrawal": "not_saved"`, and
`"error": "invalid request: reason must not contain a NUL character"`.

**Response (200 OK):**

```json
{
  "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
  "status": "withdrawn",
  "withdrawn_at": "2026-01-18T10:31:00Z"
}
```

A `200` means deletion completion was committed; it carries the existing
terminal mitigation response. Only a `200` means this request completed the
withdrawal.

**Response (202 Accepted):**

```json
{
  "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
  "status": "active",
  "withdrawal": "pending",
  "requested_at": "2026-01-18T10:31:20Z",
  "operation_id": "1f8c3d0e-2b4a-4c6d-8e0f-1a2b3c4d5e6f",
  "actor": "alice",
  "reason": "alice: false positive"
}
```

The `202` fields are all top-level. `status` is the last known mitigation
status, `active` or `escalated`, and can be out of date; check the mitigation
detail's `withdrawal_pending` and terminal status before acting on it. The
`operation_id`, `requested_at`, `actor` and `reason` are the immutable values
of the original withdrawal request. A repeat request while that withdrawal is
already pending returns `202` with those same values and sends no second speaker
RPC from that request; reconciliation retries. If the controller lost its fence
or its delete call failed or timed out after the intent was saved, or the
completion reply was lost, the answer is `202` as well.

Every rejection or unavailable answer from the withdrawal routes, including
authentication, standby, path and body rejection, and whole-request bulk
failures, uses an error body with an allowlisted `error`, a stable `code`, and
`withdrawal` set to `"not_saved"` or `"unknown"`. `error` never contains driver or
speaker text.

| Outcome | Status | Meaning |
|---|---|---|
| Completed | `200` | Deletion completion was committed; the body is the terminal mitigation response. Only this outcome is done. |
| Pending | `202` | Withdrawal intent is saved, but completion is unconfirmed and may already have happened. The body gives the last known status and the original immutable request metadata. |
| Not saved | `4xx` or `503` (stored-data decode failures keep `500`), with `"withdrawal": "not_saved"` | This attempt saved no withdrawal and sent no delete. It does not promise that the rule is still installed or that no earlier request exists. A non-active mitigation uses code `mitigation_not_active`. |
| Unknown | `503` (`withdrawal_unknown`) or `500` (`mutation_outcome_unknown`), with `"withdrawal": "unknown"` | The initial COMMIT reply was lost (`503`), or the session layer failed and may have replaced the handler's answer (`500`). Check the mitigation detail's `withdrawal_pending`, terminal status and audit entries before retrying. Never recreate the rule. |

Single and bulk refusals use `invalid_reason` (400), `not_found` (404),
`conflict_wrong_pop` or another specific conflict (409), `standby`, `fence_lost`
or `storage_unavailable` (503), or `internal_error` for stored-data failures
(500). Authentication and body errors use the [standard codes](#error-codes).
A refusal that carries no typed cause falls back to the generic code for its
status, such as `conflict` (409) or `unavailable` (503).
[`frontend/lib/withdrawal-not-saved.json`](../../frontend/lib/withdrawal-not-saved.json)
maps every code sent with `"withdrawal": "not_saved"` to its status, and a test
keeps it equal to the controller's list. The controller sends any other refusal
code with `"withdrawal": "unknown"`. Treat a `not_saved` answer whose code is not in
that list, or does not match its status, as unknown.
On error, scripts must read `withdrawal`, not infer the outcome from HTTP
status. A `429` includes `retry_after_seconds`.

After acquiring the lifecycle lock, the controller allows five seconds for
database reads and write preparation per mitigation, including each bulk item.
It reserves the last second for recording completion. This is not a response
deadline: speaker calls and COMMIT acknowledgments do not count against it.

The controller saves withdrawal intent before calling the speaker. Once saved,
an uncertain speaker reply, including no answer within the three-second
[interactive deadline](speaker-backends.md#interactive-speaker-deadline), or a
timeout preparing completion leaves the original request for reconciliation,
even after restart, and answers `202`. The mitigation keeps its previous status
until deletion and the terminal-state/audit transaction succeed. Pending cleanup
is excluded from announcement repair. The original principal and reason are
retained when the scheduler completes the request; the legacy `operator_id`
request field does not override the authenticated principal.

A withdrawal targeting another POP or a rule with another live owner returns
`409` with `"withdrawal": "not_saved"` before deleting anything. A new event or
manual request that would revive a pending deletion also returns `409`. Bulk
requests report these conflicts in their per-item results.

Enforced-mode pending requests remain pending while the controller runs in
dry-run. No terminal state, success notification or completion audit is produced
until confirmed deletion after enforcement resumes. Requests originally created
in dry-run remain local simulations.

If an earlier TTL-expiry request is already pending, a successful retry completes
that original operation as `expired`. The single-withdraw response and mitigation
detail show the actual terminal status. Detector event processing and bulk
withdrawal results retain their legacy `withdrawn` success labels, which describe
successful deletion processing rather than overriding that terminal status.

### Bulk Withdraw Mitigations

```http
POST /v1/mitigations/withdraw
Authorization: Bearer <token>
Content-Type: application/json
```

**Request:**

```json
{
  "mitigation_ids": [
    "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
    "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
  ],
  "operator_id": "jsmith",
  "reason": "false positive wave"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `mitigation_ids` | array of UUIDs | yes | Up to 100 mitigation IDs to withdraw |
| `operator_id` | string | no | Legacy field, ignored; authenticated operator identity is authoritative |
| `reason` | string | yes | Non-whitespace reason for withdrawal, 1,024 UTF-8 bytes at most and without NUL; blank or NUL returns `400` |

**Response (200 OK):**

```json
{
  "withdrawn": 1,
  "pending": 1,
  "failed": 1,
  "unknown": 0,
  "results": [
    { "mitigation_id": "7f72a903-...", "status": "withdrawn" },
    {
      "mitigation_id": "a1b2c3d4-...",
      "status": "pending",
      "mitigation_status": "active",
      "requested_at": "2026-01-18T10:31:20Z",
      "operation_id": "1f8c3d0e-...",
      "actor": "alice",
      "reason": "alice: false positive wave"
    },
    {
      "mitigation_id": "b3c4d5e6-...",
      "status": "not_saved",
      "code": "mitigation_not_active",
      "error": "Mitigation is not active. No withdrawal saved."
    }
  ]
}
```

Every item appears in `results`, in request order, and the four counts sum the
items: `withdrawn` counts committed completions, `pending` counts saved requests
with unconfirmed completion, `failed` counts only `not_saved` items, and
`unknown` counts items whose initial COMMIT reply was lost. Partial success is
supported.

Each result carries a `mitigation_id`. Its `status` is one of four values:

| Item `status` | Fields and meaning |
|---|---|
| `withdrawn` | Completion was committed. Detector event processing and bulk withdrawal keep this legacy success label even when the terminal status is `expired`. |
| `pending` | The intent was saved and completion is unconfirmed. Top-level `operation_id`, `requested_at`, `actor` and `reason` are the immutable original request metadata; `mitigation_status` is the last known `active` or `escalated` status and can be out of date. A repeat request while the withdrawal is pending returns the same metadata and sends no second speaker RPC from that request; reconciliation retries. |
| `not_saved` | This attempt saved nothing and sent no delete; it does not promise the rule remains installed or that no earlier request exists. The item has an allowlisted `error` and stable `code`, such as `mitigation_not_active` for a mitigation that is not active. |
| `unknown` | The initial COMMIT reply was lost. The item has an allowlisted `error` and `code: "withdrawal_unknown"`. Check the mitigation detail's `withdrawal_pending`, terminal status and audit before retrying; never recreate the rule. |

A bulk request itself can still fail with one of the single-route error bodies
(for example authentication, standby or a malformed body) using `error`, `code`
and `withdrawal`. If the controller loses its fence while processing the list,
it stops before later items and reports those items `not_saved`. A database
storage outage before saving reports `not_saved`. A session failure can replace
the whole response with `500` and `withdrawal: "unknown"` even after some
items ran. Check each mitigation and its audit before retrying.

### Bulk Acknowledge Mitigations

```http
POST /v1/mitigations/acknowledge
Authorization: Bearer <token>
Content-Type: application/json
```

**Request:**

```json
{
  "mitigation_ids": [
    "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
    "a1b2c3d4-e5f6-7890-abcd-ef1234567890"
  ],
  "operator_id": "jsmith"
}
```

| Field | Type | Required | Description |
|---|---|---|---|
| `mitigation_ids` | array of UUIDs | yes | Up to 100 mitigation IDs to acknowledge |
| `operator_id` | string | no | Legacy field, ignored; authenticated operator identity is authoritative |

**Response (200 OK):**

```json
{
  "acknowledged": 2,
  "failed": 0,
  "results": [
    { "mitigation_id": "7f72a903-...", "status": "acknowledged" },
    { "mitigation_id": "a1b2c3d4-...", "status": "acknowledged" }
  ]
}
```

Acknowledging marks a mitigation as reviewed by a human without changing its status. Re-acknowledging an already-acknowledged mitigation returns an error. A stored legacy `rejected` row cannot be acknowledged.

A failed item includes `error` and `code: "acknowledgment_rejected"`.
The result does not distinguish missing from ineligible IDs.
Results preserve request order, including duplicate IDs. `acknowledged` and
`failed` count request entries, matching the corresponding result statuses.
A fresh ID repeated within one request produces a successful result for each
occurrence while its stored row is updated once. Subsequent requests for that
already-acknowledged ID produce an error for each occurrence. The 100-entry limit
includes duplicates.

---

## Signal Groups

Signal groups are created by the correlation engine when `correlation.enabled` is true, for bans whose victim is in inventory. An unowned event returns before the correlation step and creates no group. Groups collect related attack events by (victim_ip, vector) within a configurable time window, enabling multi-source corroboration.

### List Signal Groups

```http
GET /v1/signal-groups
Authorization: Bearer <token>
```

**Query Parameters:**

| Param | Type | Description |
|-------|------|-------------|
| `status` | string | Filter by status: `open`, `resolved`, `expired` |
| `vector` | string | Exact case-sensitive attack vector without NUL; a value containing NUL returns `400` |
| `limit` | integer | Max results (default 100, max 1000) |
| `cursor` | string | Opaque `s1` continuation from the previous `next_cursor` (maximum 128 bytes) |
| `start` | string | RFC3339 start (inclusive); see [list filters](#list-filters) |
| `end` | string | RFC3339 end (exclusive); see [list filters](#list-filters) |

Results order by `(created_at, group_id)` descending, including tied timestamps.
Copy `next_cursor` unchanged with the same filters; omit `cursor` to start a fresh
listing. Malformed, oversized, wrong-endpoint and superseded timestamp-only
cursors return `400` with a JSON `error`. Restart from the first page to obtain a
current signal-group cursor. Filters apply before pagination. Undecodable eligible stored rows
cause `500`, including the lookahead row used for
`has_more`. Response fields are unchanged; terminal pages have `next_cursor: null`.

**Response:**

```json
{
  "groups": [
    {
      "group_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "victim_ip": "203.0.113.10",
      "vector": "udp_flood",
      "created_at": "2026-03-19T10:30:00Z",
      "window_expires_at": "2026-03-19T10:35:00Z",
      "derived_confidence": 0.75,
      "source_count": 2,
      "status": "resolved",
      "corroboration_met": true
    }
  ],
  "count": 1,
  "next_cursor": null,
  "has_more": false
}
```

**Signal Group Status:**

| Status | Description |
|--------|-------------|
| `open` | Accepting new events within the time window |
| `resolved` | Corroboration met and mitigation created |
| `expired` | Time window elapsed without sufficient corroboration |

### Get Signal Group Detail

```http
GET /v1/signal-groups/{id}
Authorization: Bearer <token>
```

Returns group metadata and all contributing events with source, confidence, and source weight. When `correlation.confidence_decay_half_life_seconds` (or the playbook override) is non-zero, `derived_confidence` is computed with exponential time decay applied — older events contribute proportionally less weight. See [ADR 022](../adr/022-confidence-decay.md).

When reports arrive together, each group refresh counts distinct sources and
computes confidence from the reports stored at that refresh. Periodic decay
updates confidence only. It does not change the source count or undo a pass.

`corroboration_met: true` means the group passed at least once. It stays true
after decay or a policy change. It does not mean the next event will be admitted.

**Response:**

```json
{
  "group_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
  "victim_ip": "203.0.113.10",
  "vector": "udp_flood",
  "created_at": "2026-03-19T10:30:00Z",
  "window_expires_at": "2026-03-19T10:35:00Z",
  "derived_confidence": 0.75,
  "source_count": 2,
  "status": "resolved",
  "corroboration_met": true,
  "events": [
    {
      "group_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "event_id": "550e8400-e29b-41d4-a716-446655440000",
      "source_weight": 1.0,
      "source": "fastnetmon",
      "confidence": 0.9,
      "ingested_at": "2026-03-19T10:30:01Z"
    },
    {
      "group_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
      "event_id": "660e8400-e29b-41d4-a716-446655440001",
      "source_weight": 0.8,
      "source": "alertmanager",
      "confidence": 0.6,
      "ingested_at": "2026-03-19T10:31:15Z"
    }
  ]
}
```

**Error Responses:**

| Status | Reason |
|--------|--------|
| 401 | Authentication required |
| 404 | Signal group not found |

---

## Signal Adapters

Signal adapter endpoints accept webhooks from external detection and telemetry systems, translate their payloads into `AttackEventInput`, and feed them into the standard event ingestion pipeline (including correlation, guardrails, and policy evaluation). See [ADR 019](../adr/019-signal-adapter-architecture.md).

### Alertmanager Webhook

```http
POST /v1/signals/alertmanager
Authorization: Bearer <token>
Content-Type: application/json
```

Accepts an [Alertmanager v4 webhook payload](https://prometheus.io/docs/alerting/latest/configuration/#webhook_config) (`version: "4"`) or a Grafana Alerting webhook contact point payload (`version: "1"`). Any other version is refused with `400`. Each alert in the `alerts[]` array is processed independently.

**Request:**

```json
{
  "version": "4",
  "status": "firing",
  "alerts": [
    {
      "status": "firing",
      "labels": {
        "victim_ip": "203.0.113.10",
        "vector": "udp_flood",
        "severity": "critical",
        "alertname": "DDoS_Alert"
      },
      "annotations": {
        "bps": "500000000",
        "pps": "1000000"
      },
      "startsAt": "2026-03-19T10:30:00Z",
      "endsAt": "0001-01-01T00:00:00Z",
      "generatorURL": "http://prometheus:9090/graph",
      "fingerprint": "abc123def456"
    }
  ],
  "groupLabels": { "alertname": "DDoS_Alert" },
  "commonLabels": {},
  "commonAnnotations": {},
  "externalURL": "http://alertmanager.example.com"
}
```

**Label Mapping:**

| AttackEventInput field | Alertmanager source | Fallback |
|---|---|---|
| `vector` | `labels.vector` | Required; `labels.alertname` is not read |
| `victim_ip` | `labels.victim_ip` | Required; `labels.instance` and annotations are not read |
| `bps` | `annotations.bps` (parsed as i64) | None |
| `pps` | `annotations.pps` (parsed as i64) | None |
| `top_src_ports` | `annotations.top_src_ports`, comma-separated ports such as `"123, 11211"`; read for firing alerts only | None |
| `confidence` | `labels.severity` → `critical`=0.9, `warning`=0.7, `info`=0.5 | 0.5 |
| `action` | `alerts[].status` ("resolved" → "unban", else "ban") | "ban" |
| `timestamp` | `alerts[].startsAt`, parsed as RFC3339 | Required |
| `event_id` (dedup) | `alerts[].fingerprint` plus canonical UTC `startsAt` with nanosecond precision | Both required |
| `source` | hardcoded `"alertmanager"` | — |

Only `labels.victim_ip` and `labels.vector` make a firing attack report. A
firing alert without either label fails as its own result with
`status: "error"`, `code: "validation_failed"`, and a message naming the
missing label. It creates no event or rule, does not affect other alerts in the
batch, and leaves the response at HTTP 200, so Alertmanager does not resend it.

`annotations.bps` and `annotations.pps` must be plain integers. Any other value,
such as `5G`, `1.5e9` or `100.0`, counts as missing, so the event never reaches a
playbook's [`min_bps` or `min_pps`](configuration.md#match-criteria). A negative
integer fails a firing alert with `status: "error"`; a resolved alert ignores it.

Both firing and resolved notifications use the same ID for one firing. A later
`startsAt` identifies a new firing even when the fingerprint is unchanged.
Equivalent timestamp offsets identify the same instant. Missing or blank
fingerprints and missing or invalid `startsAt` values fail that alert with
`status: "error"` before storing an event.

A resolved notification selects only live mitigations owned by `alertmanager`
for its victim and vector whose last creating or extending event belongs to
that firing or to an earlier firing of the same `fingerprint` on this POP. The
end time is `startsAt` on version `"4"`, and `endsAt` (counted as now when in
the future and never earlier than `startsAt`, falling back to `startsAt` when
missing or invalid) on version `"1"`. On both version `"4"` and version `"1"`,
a resolve closes every open firing of that `fingerprint` on the same source,
POP and address that started at or before the end time, whether or not the
resolve's own firing is stored, so an older firing does not hold the rule under
`reports_end`. A resolve keeps its own ID (`fingerprint` and `startsAt`), so
repeated resolves replay their stored answer and a late firing with the same ID
answers `attack_already_ended`. A firing that started after the end time stays
open. On version `"1"` a stale `endsAt` from another Grafana instance can lie
after a newer firing and then ends it too.
Other sources, POPs, fingerprints and attacks on the same victim keep holding
their rules. If a storage read or lookup fails or times out, the alert fails
with `code: "lookup_unavailable"` and HTTP `503` so the sender retries. A
resolve missing `labels.victim_ip` or `labels.vector` reads the missing values
from the stored firing with the same `fingerprint` and `startsAt`, so a
mitigation opened by an earlier release from `labels.instance` or
`labels.alertname` still ends. A resolve with missing labels and no such
stored firing fails with `validation_failed`. A firing after the end time or
another source's extension supersedes the firing, so the resolve does not
withdraw the extended rule. With `reports_end` on for `alertmanager`, a resolve also
decides on the other rules of its firing: see
[other open attacks](#ingest-attack-event). A resolve for which no firing is at
or before the end time selects nothing. Retries reuse the resolve's original target set, including
when that set was empty.

On both version `"1"` and version `"4"` payloads, Grafana data source health
alerts (`labels.alertname` of `DatasourceNoData` or `DatasourceError` carrying
Grafana's `rulename` label), firing alerts with
`annotations.grafana_state_reason` of exactly `NoData` or `Error`, and
resolved alerts with `annotations.grafana_state_reason` of exactly `Updated`,
`Error`, `NoData`, `Error, KeepLast` or `NoData, KeepLast` are ignored. Plain
Alertmanager rules with those alert names, and resolves with other reasons such
as `No Error`, are processed normally. Firing alerts with `Error, KeepLast` or
`NoData, KeepLast` stay valid attacks, and resolved alerts with `Paused` or
`RuleDeleted` still withdraw active mitigations. Each ignored alert fails as
its own result with `status: "error"` and `code: "validation_failed"` while
keeping the response at HTTP `200`, so Grafana does not retry indefinitely.
Configure Grafana attack rules with `noDataState: KeepLast`,
`execErrState: KeepLast`, and a query that always returns a value per victim;
see [Grafana Alerting webhook](../how-to/detectors/grafana.md).

For UDP reflection, set `labels.vector` to `udp_amplification` and list the
reflector source ports in `annotations.top_src_ports`. prefixd keeps only ports
in its [reflector-port library](configuration.md#amplification) and handles the
event as `udp_flood` when none remain. A `top_src_ports` annotation with an
empty or non-numeric entry, or a port above 65535, fails that alert with
`status: "error"` rather than becoming an empty list; more than 64 ports fails
it the same way. Resolved alerts ignore the annotation.

**Response (200):**

```json
{
  "processed": 1,
  "failed": 0,
  "results": [
    {
      "index": 0,
      "status": "accepted",
      "event_id": "550e8400-e29b-41d4-a716-446655440000",
      "mitigation_id": "660e8400-e29b-41d4-a716-446655440001"
    }
  ]
}
```

Alertmanager maps no destination ports, and its per-alert results carry no
`rules` field.

**Per-alert status values:**

| Status | Description |
|--------|-------------|
| `accepted` | Event created at least one mitigation; `mitigation_id` names the first |
| `extended` | Existing mitigation TTL extended |
| `covered` | A live [blackhole at transit providers](#blackhole-at-transit-providers) already covers the victim; it did not change |
| `accepted_no_mitigation` | Victim outside the effective inventory; no mitigation |
| `accepted_no_playbook` | Policy produced no action |
| `awaiting_corroboration` | Recorded in a signal group below its effective source count or confidence threshold; no mitigation created or extended, and `reason` names the failed comparisons |
| `attack_already_ended` | The resolve for this fingerprint, `startsAt` and destination was already stored. A new start time identifies a new firing |
| `duplicate` | This fingerprint and `startsAt` firing was already processed |
| `withdrawn` | A resolved alert withdrew its firing's live mitigations; `mitigation_id` is the first |
| `unban_deferred` | A resolved alert arrived inside the ban's hold; the rule stays until the lowered expiry; `mitigation_id` is the first |
| `rule_kept` | A resolved alert changed no rule. Another open attack still needs each one, the report that changed it last has no stored end, or it is a [blackhole at transit providers](#blackhole-at-transit-providers); `kept_mitigation_ids` names the rules |
| `no_active_mitigation` | A resolved alert found nothing live to withdraw |
| `error` | Processing failed for this alert (see `code` and `error`), and it counts in `failed` |

An `awaiting_corroboration` alert is included in `processed`, not `failed`, and
does not by itself change the response from `200`; a retryable sibling still
produces `503`.

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | Malformed payload (invalid JSON, version other than `"4"` or `"1"`, empty alerts) |
| 401 | Authentication required |
| 403 | The credential is not bound to `alertmanager` |
| 503 | At least one item needs a retry, for example a pending withdrawal or unavailable storage. The body lists every alert. `internal_error` alone leaves the response at `200` |

> **Note:** Alertmanager will not retry 4xx errors, so malformed payloads return 400 to prevent infinite retry loops.

**Alertmanager Configuration Snippet:**

To point Alertmanager at prefixd, add a webhook receiver and an attack alert
route to your `alertmanager.yml`:

```yaml
receivers:
  - name: 'prefixd'
    webhook_configs:
      - url: 'http://prefixd.example.com/v1/signals/alertmanager'
        http_config:
          authorization:
            type: Bearer
            # An ingest token bound to source alertmanager, in a file
            # readable by the Alertmanager user only (owned by it, mode 0400)
            credentials_file: /etc/alertmanager/prefixd-token
        send_resolved: true

# Merge into the existing route tree and put it before broader routes. An alert
# that matches goes only here; add `continue: true` to notify others as well.
route:
  routes:
    - matchers:
        - prefixd_attack="true"
      receiver: 'prefixd'
      group_by: ['victim_ip', 'vector']
      group_wait: 1s
      group_interval: 15s
```

Attack alert rules set the `prefixd_attack: "true"`, `victim_ip` and `vector`
labels; the route selects that label rather than `severity`, and the
short waits and grouping keep Alertmanager's defaults from holding back a
second victim's alert for up to five minutes.

### FastNetMon Webhook

```http
POST /v1/signals/fastnetmon
Authorization: Bearer <token>
Content-Type: application/json
```

Accepts FastNetMon's native JSON notify payload. Extracts attack vector from traffic breakdown, maps the `action` field to confidence via configurable mapping, and feeds the event into the standard ingestion pipeline (including correlation, guardrails, and policy evaluation).

**Request:**

```json
{
  "action": "ban",
  "ip": "203.0.113.10",
  "alert_scope": "host",
  "attack_details": {
    "attack_uuid": "550e8400-e29b-41d4-a716-446655440000",
    "attack_severity": "high",
    "attack_detection_source": "automatic",
    "incoming_udp_pps": 500000,
    "incoming_udp_traffic_bits": 4000000000,
    "incoming_tcp_pps": 100,
    "incoming_tcp_traffic_bits": 800000,
    "incoming_syn_tcp_pps": 0,
    "incoming_icmp_pps": 0,
    "total_incoming_pps": 500100,
    "total_incoming_traffic_bits": 4000800000,
    "total_incoming_flows": 12000
  },
  "packet_dump_detailed": [
    {
      "ip_version": "ipv4",
      "source_ip": "198.51.100.10",
      "destination_ip": "203.0.113.10",
      "source_port": 123,
      "destination_port": 40000,
      "protocol": "udp",
      "fragmentation": false,
      "packets": 1,
      "length": 486,
      "sample_ratio": 1024
    }
  ]
}
```

**Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `action` | string | yes | `"ban"`, `"unban"`, `"partial_block"`, or `"alert"`; a total-hostgroup alert accepts only `"ban"` or `"unban"` |
| `ip` | string | host alerts | Victim IP address under attack; absent from total-hostgroup alerts |
| `alert_scope` | string | no | `"host"` (or absent) for a host alert, `"hostgroup"` for a FastNetMon Advanced total-hostgroup alert; any other value is refused with `400` |
| `hostgroup_networks` | array of strings | total-hostgroup ban | Exactly one CIDR prefix, the prefix event's destination; not read on unban |
| `hostgroup_name`, `parent_hostgroup_name` | string | no | Kept in `raw_details` |
| `attack_details` | object | no; total-hostgroup alerts need it | Traffic metrics and classification (see below) |
| `packet_dump_detailed` | array | no | Sampled packets as FastNetMon serializes them. prefixd reads `protocol`, `destination_ip`, `source_port` and `packets` of each entry and ignores entries it cannot read |

**Attack Details Fields:**

| Field | Type | Description |
|-------|------|-------------|
| `attack_uuid` | string | Unique attack ID (used as `external_event_id` for dedup); required for total-hostgroup alerts |
| `attack_severity` | string | Severity: `"low"`, `"middle"`, `"high"` |
| `attack_detection_source` | string | How detected: `"automatic"`, `"manual"` |
| `incoming_udp_pps` | integer | UDP packets per second |
| `incoming_udp_traffic_bits` | integer | UDP bits per second |
| `incoming_tcp_pps` | integer | TCP packets per second |
| `incoming_syn_tcp_pps` | integer | SYN TCP packets per second |
| `incoming_icmp_pps` | integer | ICMP packets per second |
| `total_incoming_pps` | integer | Total incoming packets per second |
| `total_incoming_traffic_bits` | integer | Total incoming bits per second |
| `total_incoming_flows` | integer | Total incoming flow count |
| `attack_detection_threshold_direction` | string | Trigger direction for host and total-hostgroup reports; unknown or missing means undirected |
| `total_outgoing_pps` | integer | Total outgoing packets per second |
| `total_outgoing_traffic_bits` | integer | Total outgoing bits per second |
| `outgoing_udp_pps`, `outgoing_tcp_pps`, `outgoing_syn_tcp_pps`, `outgoing_icmp_pps` | integer | Outgoing packets per second by protocol. With the bits below they name an [attack that the address sent](#outgoing-reports); an invalid value counts as missing |
| `outgoing_udp_traffic_bits`, `outgoing_tcp_traffic_bits`, `outgoing_icmp_traffic_bits` | integer | Outgoing bits per second by protocol |

**Confidence Mapping:**

The `action` field maps to a confidence score (configurable in correlation config):

| Action | Default Confidence |
|--------|--------------------|
| `ban` | 0.9 |
| `partial_block` | 0.7 |
| `alert` | 0.5 |
| Other | 0.5 |

Override per-source confidence in `prefixd.yaml`:

```yaml
correlation:
  sources:
    fastnetmon:
      weight: 1.0
      type: detector
      confidence_mapping:
        ban: 0.95
        partial_block: 0.8
        alert: 0.4
```

**Vector Classification:**

The attack vector is automatically classified from the traffic breakdown in `attack_details`:

- **UDP dominant** → `udp_flood`, or `udp_amplification` when sampled packets
  show reflector source ports (below)
- **SYN TCP dominant** (more than 60% of TCP PPS, compared exactly, and above
  UDP and ICMP) → `syn_flood`
- **ICMP dominant** → `icmp_flood`
- **Other TCP** → `ack_flood`
- **No details** → `unknown`
- **Most incoming traffic is something else**, such as GRE or ESP, which
  FastNetMon counts only in the total → `unknown`. The protocol above needs at
  least half of `total_incoming_pps`. UDP is also `unknown` when more than half
  of `total_incoming_traffic_bits` is outside TCP, UDP and ICMP. TCP is also
  `unknown` when SYN has less than half of `total_incoming_pps` and TCP's shares
  of the two totals add up to less than 100%. A missing or zero total is not
  compared, and an outgoing attack keeps its vector. An
  [attack that the address sent](#outgoing-reports) is classified the same way
  from the outgoing counters instead, and is `unknown` without them. See the
  [FastNetMon guide](../how-to/detectors/fastnetmon.md#when-the-vector-is-unknown).

For a UDP-dominant attack, prefixd sums the UDP entries of
`packet_dump_detailed` per `source_port`, weighted by `packets`. For an incoming
attack it counts only entries whose `destination_ip` is the victim. Each
[reflector-port library](configuration.md#amplification) port whose share of
sampled UDP packets is at least `amplification.min_src_port_share` (default
0.2) is kept, ranked by share. If any port is kept, the event is
`udp_amplification` with those ports in `top_src_ports`. Otherwise, including
with no dump, an empty dump or entries that do not parse, the vector above
stands. TCP and ICMP attacks are never classified as amplification.

**Response (202 Accepted):**

```json
{
  "event_id": "550e8400-e29b-41d4-a716-446655440000",
  "external_event_id": "550e8400-e29b-41d4-a716-446655440000",
  "status": "accepted",
  "mitigation_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d"
}
```

The response uses the same `EventResponse` shape as `POST /v1/events`.
`awaiting_corroboration` includes a `reason` and null `mitigation_id`.
FastNetMon maps no destination ports, so there are no destination splits or
policy omissions. Source-port steps can still produce `rules` and a partial
admission can carry a `warning`.

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | Malformed payload (invalid JSON, missing `ip` or `action`, invalid IP), an unsupported `alert_scope`, or a total-hostgroup alert that cannot be mapped exactly (below) |
| 401 | Authentication required |
| 403 | The credential is not bound to `fastnetmon` (host alert) or `fastnetmon-hostgroup` (total-hostgroup alert) |
| 422 | Guardrail rejection (safelist, quotas, new mitigation rate, prefix length, detector prefix admission) |
| 503 | A ban [failed on the database](#ingest-attack-event), the controller is in standby or draining, or an unban's delete failed or is ambiguous. Retry in order. A stored unban reuses its targets only with the same `attack_uuid`, source and POP. [Check before retrying a host unban](#retrying-after-a-connection-error) |

**Total-hostgroup alerts:**

A FastNetMon Advanced total-hostgroup alert
([published format](https://github.com/FastNetMon/fastnetmon-json-schema))
needs a credential bound to `fastnetmon-hostgroup`. A ban becomes one
[detector prefix event](#detector-prefix-events): its single
`hostgroup_networks` entry is `victim_ip`, `attack_details.attack_uuid` is
`event_id`, and the vector comes from the counters only, so it is never
`udp_amplification` and has no ports. The ban is refused with `400` when it
has no network, several networks or a single address, no `attack_uuid`, or
when any of `incoming_udp_pps`, `incoming_tcp_pps`, `incoming_syn_tcp_pps` and
`incoming_icmp_pps` is missing, negative or not an integer, or SYN exceeds
TCP. An unban needs only `attack_uuid`: it resolves the prefix from this
source's ban with that ID and withdraws what that ban created or last
extended. When this source has no ban with that ID, the unban answers `202`
with `no_active_mitigation` and the nil `event_id`, and is not stored, since it
has no destination. See the
[FastNetMon guide](../how-to/detectors/fastnetmon.md#carpet-bombing-and-prefix-events)
for the vector rule and setup.

**FastNetMon Configuration Snippet:**

To configure FastNetMon Community to use prefixd, set the notify script in `/etc/fastnetmon.conf` (this replaces any existing `notify_script_path`; see the FastNetMon guide below for a wrapper that runs both):

```
notify_script_path = /opt/prefixd/scripts/prefixd-fastnetmon.sh
```

Or configure FastNetMon Advanced to use the webhook endpoint directly:

```
notify_script_format = json
notify_script_path = /usr/bin/curl -s -X POST http://prefixd.example.com/v1/signals/fastnetmon -H 'Content-Type: application/json' -H 'Authorization: Bearer <token>' -d @-
```

See `docs/how-to/detectors/fastnetmon.md` for a complete integration guide.

### Generic Webhook Adapter

For detectors without a native adapter, configure a generic webhook adapter in
`correlation.yaml` and POST arbitrary JSON. Fields are extracted via JSONPath.

```http
POST /v1/signals/webhook/{name}
Content-Type: application/json
X-Signature-SHA256: <hex-encoded HMAC-SHA256 of request body>

<any JSON payload matching the adapter's field mappings>
```

**Path parameter:**

- `name` — Must match a `webhook_adapters[].name` entry in `correlation.yaml`. Names are restricted to `[a-z0-9-]{1,64}`.

**Authentication:**

- `hmac` — HMAC-SHA256 over the raw request body. Header name is configurable (default `X-Signature-SHA256`). The hex digest may be prefixed with `sha256=` (GitHub-style). Secret is read from the env var named in `auth.secret_env`.
- `bearer` — An ingest token bound to the adapter's name in `Authorization: Bearer`, or an Admin; a token bound to another source, an operator token and an Operator session get `403`.
- `none` — The request's own credentials decide, which only `http.auth.mode: none` admits; an adapter with `auth.type: none` is refused at load in any other mode.

The adapter's name is the events' `source`. An HMAC signature is the
credential, so `Authorization` is ignored, and audit rows name
`webhook:<adapter>`. `auth.secret_env` must name a `PREFIXD_WEBHOOK_` variable
holding at least 32 bytes.

Every `fields.*` JSONPath must select at most one value. A missing path keeps
the field's default: `ban` for action, receipt time for timestamp, absent
rates, confidence, source ID and ports, and `unknown` or `default_vector` for
vector. A `null` value keeps that default for action, vector, rates,
confidence, source ID and ports; `victim_ip` is required, so a missing or null
`victim_ip` is refused, and a null `timestamp` refuses a ban and becomes the
receipt time for an unban. Selecting several values rejects that event with a
`validation_failed` mapping error naming the field. Each path of a `computed`
transform follows the same rule. An unban still reaches its rules when
`timestamp`, `bps`, `pps`, `confidence`, `top_dst_ports` or `top_src_ports`
selects several values or a bad value: those fields are dropped. Several
matches on `action`, `vector`, `victim_ip` or `source_id` refuse the event
instead of guessing a rule selector.

An adapter named in `blackhole.detector_sources` or
`guardrails.detector_prefix_sources` refuses a payload with `400` before
admission when any ban in it has no event ID, because `fields.source_id` is
absent, null or the wrong type: a signed body has no
nonce, and only the event ID makes a replay a duplicate. Several matches on
`fields.source_id` are a per-item mapping error. An HMAC adapter
refuses an unban with no event ID as that item's `error`, counted in `failed`,
and processes the rest of the payload, so every unban it runs has an ID a
replay reuses its original targets by. An unban reports
`withdrawn`, `unban_deferred`, `rule_kept` or `no_active_mitigation`, and names
kept rules in `kept_mitigation_ids`. A failed ban or unban
is an `error` counted in `failed`. Only a retryable item triggers `503`.
For example, `storage_unavailable` asks for a resend, but `internal_error`
does not. The body includes every item. Configure `fields.source_id`
to supply a stable event ID: resending then deduplicates admitted bans and
retries unapplied ones. A ban without an ID has no replay identity and is
evaluated as a new event on every resend. Client and policy refusals keep the
existing `200` aggregate response with per-item errors. Both webhook and Alertmanager
items with `status: "error"` include `code`, for example `validation_failed`,
`safelisted`, `storage_unavailable` or `withdrawal_incomplete`. A mapping
configuration error uses `config_invalid`. An item code carries no HTTP status
of its own: a `config_invalid` item sits inside the `200` envelope (or `503`
when another item needs a retry), not a `422`. FastNetMon and corroborator
requests return a single [standard error](#error-responses) on failure.

**Response:**

```json
{
  "processed": 2,
  "failed": 0,
  "results": [
    { "index": 0, "status": "accepted", "event_id": "…", "mitigation_id": "…" },
    { "index": 1, "status": "duplicate" }
  ]
}
```

An `awaiting_corroboration` item includes its `reason`, counts in `processed`,
not `failed`, and does not itself trigger a `503` response.

A result reports the first affected `mitigation_id`, not `mitigation_ids`, and
every rule an unban kept in `kept_mitigation_ids`.
For a split ban, read the IDs from successful `rules` entries. The array uses
the [same fields and order as the event response](#ingest-attack-event) and
is omitted when empty, including when corroboration is unmet. `warning` and
`announcement_outcome` are preserved when present.

**Configuration example** (`configs/correlation.yaml`):

```yaml
webhook_adapters:
  - name: radware
    enabled: true
    auth:
      type: hmac
      secret_env: PREFIXD_WEBHOOK_RADWARE_SECRET
      header: X-Signature-SHA256
      algorithm: sha256
    root_path: "$.alerts[*]"
    fields:
      victim_ip: "$.target.ip"
      vector: "$.alert_type"
      timestamp: "$.time"
      bps: "$.metrics.bps"
      pps: "$.metrics.pps"
      confidence: "$.score"
      source_id: "$.id"
    vector_map:
      UDP_FLOOD: udp_flood
      SYN_FLOOD: syn_flood
    default_vector: unknown
    confidence_scale: 100
    source_id_prefix: "radware-"
```

See `docs/reference/configuration.md` for the complete schema.

### Corroborator Signal

Ingest a **corroborating signal** from a source configured with
`mode: corroborating` in `correlation.yaml`. Corroborators don't carry a
`victim_ip`; instead they match open signal groups on lighter dimensions
(`customer_id`, `pop`, `service_id`, `interface`) declared in the
source's `match_dimensions`. See [ADR 021](../adr/021-corroborating-signals.md).

```http
POST /v1/signals/corroborator
Content-Type: application/json

{
  "source": "router-cpu",
  "vector": "udp_flood",
  "customer_id": "cust_42",
  "pop": "iad1",
  "service_id": "svc_web",
  "interface": "et-0/0/12",
  "confidence": 0.6
}
```

**Fields:**

- `source` — Must match a `sources` entry in `correlation.yaml` with
  `mode: corroborating`.
- `vector` *(optional)* — When set, only groups with a matching `vector`
  are eligible. When absent, any open group matching on dimensions is
  eligible.
- `customer_id`, `pop`, `service_id`, `interface` *(optional)* — At
  least one must be populated AND must appear in the source's
  `match_dimensions`. Matching is OR across **declared** dimensions
  only; undeclared fields are ignored even if populated. This prevents
  a source configured for `[pop]` from accidentally attaching to groups
  via a stray `customer_id`.
- `confidence` *(optional)* — Finite 0.0–1.0 inclusive, or null. Invalid values
  return 400 before events, groups or cached signals change. Contributes to the group's
  `derived_confidence` via the source's configured `weight`.

**Response:**

```json
{
  "signal_id": "a4f1b2c3-…",
  "status": "attached",
  "attached_group_ids": ["e2b9…-1f3c"]
}
```

- `status` = `attached` when at least one open signal group matched and
  was strengthened. `status` = `cached` when no group matched; the
  signal is held for up to `window_seconds` and drained on matching
  primary event arrival.
- `attached_group_ids` — UUIDs of signal groups this signal contributed
  to.

> **v0.17.0 breaking change:** the always-true `cached` field on this
> response was dropped. `status ∈ {attached, cached}` is the canonical
> discriminator. Update integrations that read `cached` to read
> `status === "cached"` instead.

**Error responses:**

- `400` — `source` is not configured, is configured as `mode=primary`,
  or none of its declared `match_dimensions` were populated on the
  signal.
- `400` — `source` is blank or over 1024 bytes, another text field is over 255
  bytes, or a text field, including `raw_details`, contains a NUL character.
- `400` — correlation engine is disabled.

**Invariant:** A signal group composed entirely of corroborating
signals never triggers a mitigation, regardless of how high its
`derived_confidence` climbs. Primary events are required. Corroborator
responses are unchanged and a corroborator never requests a ban; a later
primary event is still needed.

### Get Corroborator Activity

```http
GET /v1/signals/corroborator/activity?minutes=60
```

Returns per-source corroborator activity aggregated across the live
cache (`corroborating_signals`) and attached corroborator rows on
signal groups (`signal_group_events WHERE is_corroborating`). Intended
for operator dashboards; corroborating-only sources never appear in
the primary `/v1/events` stream, so this endpoint is how the UI knows
they're alive.

**Query parameters:**

- `minutes` *(optional, default 60, range 1–1440)* — Lookback window.

**Response:**

```json
{
  "since": "2026-04-19T16:00:00Z",
  "sources": [
    {"source": "router-cpu",       "last_seen": "2026-04-19T16:59:21Z", "count": 42},
    {"source": "pop-utilization",  "last_seen": "2026-04-19T16:58:05Z", "count": 11}
  ]
}
```

Each source may be counted once per table if it both attached to a
group and kept its live cache row for late fan-out; the intent is
"activity volume", not "distinct signals".

---

### List Cached Corroborators (admin)

```http
GET /v1/signals/corroborator/cache?source=router-cpu&limit=200
```

**Admin-only.** Lists corroborating signals currently in the cache that
are unattached and unexpired — i.e., signals that posted before any
matching primary event landed and are still waiting inside the
`window_seconds` TTL. Use this to debug a `mode: corroborating` source
that ingests heavily but never seems to attach.

**Query parameters:**

- `limit` *(optional, default 100, range 1–1000)* — Page size.
- `source` *(optional)* — Exact case-sensitive signal source name without NUL;
  a value containing NUL returns `400`.

**Response:**

```json
{
  "now": "2026-04-29T18:23:00Z",
  "total": 17,
  "by_source": [
    {"source": "router-cpu",      "count": 11},
    {"source": "pop-utilization", "count": 6}
  ],
  "signals": [
    {
      "signal_id": "...",
      "source": "router-cpu",
      "vector": "udp_flood",
      "customer_id": null,
      "pop": "iad1",
      "service_id": null,
      "interface": null,
      "confidence": 0.7,
      "weight": 0.6,
      "ingested_at": "2026-04-29T18:22:55Z",
      "expires_at":  "2026-04-29T18:27:55Z",
      "raw_details": {...},
      "attached_group_ids": []
    }
  ]
}
```

- `total` and `by_source[]` summarize **unattached, unexpired** rows
  globally (not just the page).
- `signals[]` is paginated by `limit` and ordered by `ingested_at` desc.
- Pair this with the new `prefixd_corroborator_cache_size{source}`
  gauge for alerting on caches growing without bound.

---

## Safelist

### List Safelist

```http
GET /v1/safelist
Authorization: Bearer <token>
```

**Response:**

```json
[
  {
    "prefix": "10.0.0.1/32",
    "reason": "Router loopback",
    "added_by": "admin",
    "added_at": "2026-01-15T08:00:00Z",
    "expires_at": null
  }
]
```

### Add to Safelist

**Admin only.**

```http
POST /v1/safelist
Authorization: Bearer <token>
Content-Type: application/json
```

**Request:**

```json
{
  "operator_id": "admin",
  "prefix": "10.0.0.1/32",
  "reason": "Router loopback"
}
```

**Response (201 Created):**

```json
{
  "withdrawn_mitigation_ids": ["550e8400-e29b-41d4-a716-446655440000"]
}
```

**409 `protection_loss_unconfirmed`:** both default routes, including on an
empty inventory, require [confirmation](#confirm-protection-loss). So does a
non-host entry that contains a whole customer prefix or covers all assets of a
customer with no prefix in that family. Host bits do not narrow a network:
`203.0.113.10/2` covers `192.0.0.0/2`. A single host needs no confirmation.
Even a smaller subnet requires confirmation if it meets the
[reload threshold](configuration.md#protection-loss) or removes any customer's
last eligible address in either family. A refusal saves nothing and starts no withdrawals.
Repeat the same `prefix` and `reason` with `confirm_protection_loss` after review.
Re-adding a broad entry still requires confirmation.

The safelist applies to **all POPs sharing this database**. The estimate
uses only the receiving controller's inventory. Check other POPs before
adding an entry, even when this controller does not ask for confirmation.

An IPv4-mapped prefix (`::ffff:203.0.113.10/128`) returns `400` naming the
IPv4 form, because it would never protect the IPv4 host. An IPv6 prefix length
with a leading zero (`2001:db8::/032`) returns `400`, because PostgreSQL cannot
parse it as `inet` and one stored row would fail every safelist overlap check. A
NUL in `prefix` or `reason` returns `400 validation_failed` naming that field.

Adding an entry also withdraws every live blackhole and non-host FlowSpec rule
on this POP whose destination overlaps the prefix in either direction, under
the lifecycle mutex, with the system reason `safelisted after admission`
(ADR 027, ADR 038). Host FlowSpec rules and source-only FlowSpec rules are not
covered. A later ban that would otherwise add or extend a rule for a covered
host is refused with `422 safelisted`, so a live rule ends at its current
deadline. Dry-run rules are retired locally without a speaker call. Withdraw a
host FlowSpec or source-only FlowSpec rule by hand with
`POST /v1/mitigations/{id}/withdraw` or
`prefixdctl mitigations withdraw <id> --reason <reason>`. Already pending
withdrawals keep their original actor, reason and operation ID and are not this
request's completions.

All covered withdrawal intents are saved in one transaction before any delete.
Owners are checked against the active mitigations read under the lifecycle
mutex before the transaction. The transaction then locks the covered rows in
mitigation-ID order and rechecks the active version, POP, speaker target and
existing pending intent. A conflicting row is left out and named in
`withdrawal_error`; the remaining rows are still saved. A source-only rule is
skipped before its destination is parsed; a malformed destination on another
applicable row is reported without stopping the others.

After recording commits, each saved request is finished in its own lifecycle
lock turn, with its own five-second database budget and one bounded delete.
`withdrawn_mitigation_ids` lists only completions acknowledged by this request,
and only after all covered intents were recorded. A request reconciliation
already completed is neither an error nor this request's completion. After the
first failed delete, this request attempts no further deletes; saved requests
remain pending for reconciliation. An addition that covers many rules finishes
them one after another, so a client may give up before the answer; saved
withdrawals then finish through reconciliation.

The response is `201` once the safelist entry is stored. `withdrawal_error` is
present when:

- the lookup fails: no withdrawal intent is saved and nothing is deleted;
- recording the covered intents is not confirmed: the time ran out, the
  controller lost its fence, or the commit reply was lost. After a lost reply
  every intent may have been saved. This request attempts no deletes, and the
  message directs you to check active mitigations and pending withdrawals before
  repeating the addition;
- a covered row conflicts or has a malformed destination: that row is omitted,
  while others are saved and may complete;
- a saved withdrawal does not finish: completed IDs are still listed, and the
  rest remain pending for reconciliation.

The safelist insert and its `safelist_add` audit entry commit in one
transaction; a failed audit write rolls the entry back. The audit row carries
the authenticated operator, the prefix as `target_id`, and the request's
`reason`. A standby or a controller that loses its fence before commit answers
`503` and stores neither.

Add and delete run one after another under the controller's lifecycle lock,
each under its own fence turn. Another POP controller sharing the database has
its own lock, so changes to different prefixes can interleave. When the
prefix already has an entry, an add and a delete for it serialize on
PostgreSQL's row lock, and the last commit wins. When the prefix has no entry,
there is no row to lock. A delete does not see an add that has not committed
yet. It answers `404` and writes no audit row, and the add then commits and
leaves the entry in place. Check `GET /v1/safelist` after a `404` if another
controller may be adding the same prefix.
Withdrawal requests saved by an add belong to the controller that recorded them
and still finish if another controller deletes the entry. There is no
database-wide lock across POPs; holding one across speaker calls or a batch of
withdrawals would couple independent controllers.

Multiple reasons are joined with `; `. A lost `COMMIT` reply answers `500`
`mutation_outcome_unknown`, with no sweep attempted by that request. The stored
entry is used by reconciliation, which withdraws covered enforced-origin
blackhole and non-host FlowSpec rules on its next pass; covered dry-run rules
stay until they expire. Check `GET /v1/safelist` and active mitigations before
retrying. A `500` failure before `COMMIT` answers `internal_error` and saves
nothing; other refusals keep their own status.

```json
{
  "withdrawn_mitigation_ids": [],
  "withdrawal_error": "Safelist saved; withdrawal recording was not confirmed, and this request attempted no deletes. Check active mitigations and pending withdrawals, then repeat the safelist addition for remaining matches."
}
```

### Remove from Safelist

**Admin only.**

```http
DELETE /v1/safelist/{prefix}
Authorization: Bearer <token>
```

`prefix` is the stored CIDR, e.g. `8.9.8.9/32`. Both a percent-encoded separator
(`/v1/safelist/8.9.8.9%2F32`) and a literal slash (`/v1/safelist/8.9.8.9/32`)
are accepted, so proxies that decode `%2F` work too. Delete compares the exact
stored text, so a row stored by an earlier release with a spelling the API now
refuses, such as `2001:db8::/032`, is still removable by that spelling.

**Response (204 No Content)**

The delete and its `safelist_remove` audit entry commit in one transaction.
The row carries the authenticated operator, the prefix as `target_id`, and
`reason: null` because the delete endpoint takes no reason. A failed audit write
rolls the delete back. The delete takes the controller lifecycle lock and
checks a fresh fence turn immediately before commit.

The deletion applies at once to new rules, extensions, automatic renewal and
repair, also when the prefix is still under `safelist.prefixes` in
`prefixd.yaml`. A restart imports that list again and brings the entry back, and
so does the first takeover by a standby that started after the deletion with the
old list. Remove the entry from every controller's file and restart such
standbys.

**Response (400 Bad Request)** — the path prefix is over 1,024 bytes or contains
a NUL; nothing is deleted or audited.

**Response (404 Not Found)** — prefix is not in the safelist; no audit row is
written.

**Response (503 Service Unavailable)** — the controller is standby or lost its
fence; the entry stays.

A lost `COMMIT` reply answers `500 mutation_outcome_unknown`. Check
`GET /v1/safelist` before retrying. A retry after a delete that landed answers
`404`. A `500` failure before `COMMIT` answers `internal_error` and leaves the
entry in place; other refusals keep their own status.

---

## Authentication Endpoints

### Login

```http
POST /v1/auth/login
Content-Type: application/json
```

**Request:**

```json
{
  "username": "admin",
  "password": "secret"
}
```

**Response (200 OK):**

```json
{
  "operator_id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "admin",
  "role": "admin"
}
```

Sets a session cookie for subsequent requests. Every sign-in gets a new session
ID, including when it replaces an existing session.

**Response (400 Bad Request):** `validation_failed` with the message
`invalid username or password` when the username is not 1 to 64 letters,
digits, `_` or `-`, or is reserved, or when the password is empty or longer
than 256 bytes. The request is rejected before operator lookup and the username
login throttle, so the same input always fails.

**Response (401 Unauthorized):** Invalid credentials. A refusal logs
`password sign-in failed` at most once every 60 seconds, with the transport peer
and a `suppressed` count. It never logs the attempted username or password, and
an unknown username looks the same as a wrong password. See
[failed sign-ins](../how-to/oidc.md#failed-sign-ins).

**Response (403 Forbidden):** `http.auth.mode: none` disables named login with
`login_disabled`; `http.auth.mode: mtls` disables it with `login_disabled_mtls`
because clients authenticate by certificate and a session would be unused. The
request is rejected before operator lookup, the username login throttle, or any
session write.

**Response (503 Service Unavailable):** `lookup_unavailable` means the
controller could not read the session or operator. `storage_unavailable`
means it could not confirm session rotation or save. No new cookie is issued.
The previous session may already have ended. Check PostgreSQL before retrying.

### Directory Sign-in

```http
GET /v1/auth/oidc/login
GET /v1/auth/oidc/callback
```

A browser opens these to [sign in with a directory account](../how-to/oidc.md).
They are not for API clients. Both answer `303`, whether they succeed or fail:

- `login` redirects to the identity provider and sets a 5-minute cookie that ties
  the sign-in to that browser.
- `callback` signs the browser in and redirects to `/`. It does not change that
  cookie, so a newer sign-in in another tab still works.
- After a failure, both redirect to `/login?sso_error=<code>`. The code is
  `not_enabled`, `login_expired`, `provider_error`, `provider_unavailable`,
  `invalid_response`, `no_role`, `rate_limited` or `internal_error`. See
  [failed sign-ins](../how-to/oidc.md#failed-sign-ins).

Each callback works once, and only in the browser that started the sign-in. The
callback ignores cookies on a request with an `Authorization: Bearer` header, so
it cannot sign that request in. `GET /v1/health` returns `"oidc_enabled": true`
when directory sign-in is configured, and otherwise leaves the field out.

### Logout

```http
POST /v1/auth/logout
```

**Response (200 OK)**

Ends this browser's session only. Other devices stay signed in, and directory
users stay signed in to their identity provider. Open WebSocket connections are
not closed. A directory user's closes when its session would have ended, but a
local user's has no end time; see
[live event feeds](../how-to/oidc.md#live-event-feeds). A request from the same
session that was already authorized can still finish.

Deletes the stored session and clears its cookie. This endpoint remains available
in `none` mode so clients can remove a session retained from another mode.

A request with no session has nothing to delete and answers `200` in every mode.
Sign-out only clears a session. It does not revoke a client certificate.

**Errors**

| Status | Meaning |
| --- | --- |
| `503` | `storage_unavailable`: the session store could not confirm deletion. |
| `500` | `internal_error`: sign-out failed for another reason. |

The session may still be valid. Retry when storage recovers.
On an error the cookie is not cleared, and the response carries the standard
JSON error body with its `code`.

The session layer loads the session before logout runs. If loading the
cookie's session or its user fails before the handler runs, logout answers
`503` and sets no cookie. The session may still be valid; retry when storage
recovers.

### Current User

```http
GET /v1/auth/me
```

**Response (200 OK):**

```json
{
  "operator_id": "550e8400-e29b-41d4-a716-446655440000",
  "username": "admin",
  "role": "admin"
}
```

For a directory user, `operator_id` is the account ID, `username` is the audit
actor `oidc:<account_id>` and `role` is this session's role. `display_name` is
included if the issuer sent a usable name. It is never used for authorization.

**Response (401 Unauthorized):** Not logged in, or authentication mode is `none`.
Anonymous access does not create an authenticated operator profile. In `mtls`
mode, a leftover session whose user cannot be read also answers `401`.

---

## API token management

Token routes are identity management and need an Admin session. Every token
is refused with 403, admin tokens included, because a stolen admin token that
could mint replacements would survive its own revocation. mTLS clients and
`none` mode get 403 too; manage tokens there with `prefixdctl tokens`. Each create and revoke writes an
audit row in the same transaction: action `api_token.create` or
`api_token.revoke`, target type `api_token`, target ID the token name, details
`scope`, `source`, `pop` and `expires_at`, and the Admin's username as actor.

### Create API Token

```http
POST /v1/tokens
Content-Type: application/json
```

**Request:**

```json
{
  "name": "fnm-pop1",
  "scope": "ingest",
  "source": "fastnetmon",
  "pop": "iad1",
  "expires_at": null
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `name` | string | yes | `^[a-z0-9][a-z0-9-]{0,57}$`; never reused |
| `scope` | string | yes | `ingest`, `operator` or `admin` |
| `source` | string | for `ingest` | `^[a-z0-9][a-z0-9_-]{0,63}$`; refused for other scopes |
| `pop` | string | no | Accept the token only on controllers with this POP |
| `expires_at` | RFC 3339 | no | In the future; omit for no expiry |

**Response (201 Created):** the [token record](#token-record) plus `token`, the
only time the secret appears.

```json
{
  "token_id": "uuid",
  "name": "fnm-pop1",
  "scope": "ingest",
  "source": "fastnetmon",
  "pop": "iad1",
  "created_at": "2026-11-15T12:00:00Z",
  "created_by": "admin",
  "expires_at": null,
  "last_used_at": null,
  "revoked_at": null,
  "revoked_by": null,
  "token": "prefixd_<43 base64url characters>"
}
```

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | Invalid name, scope, source, POP or expiry |
| 401 | Not authenticated |
| 403 | Not an Admin session |
| 409 | Name already used, by a revoked token too |

**Lost reply or uncertain commit:** the token may exist and work although its
secret was never received, and it can still appear in the [list](#list-api-tokens)
a little later. If it is there and yours, revoke it. Create the new token under
another name: a stored name answers `409` and never returns the secret again.

### List API Tokens

```http
GET /v1/tokens
```

**Response:** `{"tokens": [<token record>, ...], "count": 1}`, every token,
revoked ones included, oldest first. No secret or hash is returned.

#### Token record

| Field | Description |
|-------|-------------|
| `token_id` | UUID |
| `name` | Token name; operator and admin tokens act as `token:<name>` |
| `scope` | `ingest`, `operator` or `admin` |
| `source` | Bound source of an ingest token, otherwise null |
| `pop` | Bound POP, or null for every POP sharing the database |
| `created_at`, `created_by` | Creation time, and the local Admin's username, a directory Admin's `oidc:<account_id>` or `prefixdctl` |
| `expires_at` | Expiry, or null |
| `last_used_at` | Last successful use, written at most once a minute |
| `revoked_at`, `revoked_by` | Revocation time and actor, or null |

### Rotate API Token

```http
POST /v1/tokens/fnm-pop1/rotate
Content-Type: application/json

{"name":"fnm-pop1-r2","expires_at":"2030-01-01T00:00:00Z"}
```

`POST /v1/tokens/{name}/rotate` requires an Admin session. The path names the
original. The JSON object requires exactly two fields:

| Field | Meaning |
| --- | --- |
| `name` | A new, unused [token name](#create-api-token), even if the old credential has expired. |
| `expires_at` | A future RFC 3339 timestamp within 100 years, or explicit `null` for no expiry. Omission is not allowed. |

**201 Created:** the [token record](#token-record) plus `token`, as for
creation. Save the secret immediately in the client's secret store. It is
shown once. The scope, source and POP are copied, including an unbound POP.
A binding to another POP stays restricted to that POP. Both ingest tokens
count as one detector source. The new token has a separate ID and starts
with no recorded use. Its `api_token.create` audit entry targets the new
name and includes `rotated_from` with the original name. The entry and
credential commit together.

**Cutover:** the original keeps working until its own expiry or revocation.
Install the replacement on every client, reload each and verify authenticated
delivery before [revoking the original](#revoke-api-token). A last-use stamp
does not prove every client switched. A failed rollout can use the old
credential only while it is valid. Rotating an expired credential does not
reactivate it. Revoke a compromised credential immediately instead of
waiting for overlap. In the dashboard, use **Settings → Access → API tokens →
Rotate**. See [dashboard cutover](../how-to/deployment.md#create-api-tokens).

| Status | Meaning |
| --- | --- |
| 400 | Invalid replacement name or expiry, or the original was revoked. |
| 401 | Missing, invalid or ended session. |
| 403 | Not an Admin session. A bearer credential takes precedence over a cookie. |
| 404 | Original not found. |
| 409 | Replacement name already used, including a prior successful request. No secret is returned. |
| 422 | Wrong body shape, missing field, invalid timestamp encoding or extra field, including a binding override. |
| 503 | Standby or storage unavailable. |

**Lost reply or uncertain commit:** do not automatically retry, change the
name or fall back to creation. Check the [list](#list-api-tokens), creator
and audit for the proposed name. An absent row can still be in flight. If
retrying, use the identical request. At most one issuance can commit under
that name. If it committed and the secret was lost, confirm ownership before
revoking that replacement, then issue under a fresh name. Never revoke an
unrelated name collision. A different name creates another credential.

### Revoke API Token

```http
POST /v1/tokens/{name}/revoke
```

Revokes the token and returns its record. Revocation takes effect on the next
request on every controller sharing the database. Revoking an already revoked
token returns the same record and writes no second audit row.

| Status | Reason |
|--------|--------|
| 200 | Revoked, or already revoked |
| 401 | Not authenticated |
| 403 | Not an Admin session |
| 404 | No token has that name |

## Operators (Admin Only)

Creating and deleting operators and setting or resetting a password are
identity management, like [token management](#api-token-management): they need
a signed-in session. Every API token is refused with 403, admin tokens
included, and so are mTLS clients and `none` mode. Without the rule, a stolen
admin token could create an Admin operator or reset an Admin's password, sign
in, and keep access after the token is revoked. Automation that manages
operators uses `prefixdctl operators` on the local database or an Admin
session. Listing operators stays open to every Admin principal.

Operators are local accounts. [Directory accounts](#directory-accounts-admin-session-only)
are listed separately. They have no password or fixed role.

### List Operators

```http
GET /v1/operators
```

Each local operator's `created_by` is the creating Admin's local username or
permanent `oidc:<account_id>`. A `null` means no creator was recorded, including
for accounts created with `prefixdctl`. A password reset does not change it.
The dashboard and [`prefixdctl operators list`](cli.md#list-operators) show the
same value.

**Response:**

```json
{
  "operators": [
    {
      "operator_id": "uuid",
      "username": "admin",
      "role": "admin",
      "created_at": "2026-01-15T08:00:00Z",
      "created_by": null,
      "last_login_at": "2026-01-18T10:30:00Z"
    }
  ],
  "count": 1
}
```

### Create Operator

```http
POST /v1/operators
Content-Type: application/json
```

**Request:**

```json
{
  "username": "jsmith",
  "password": "securepassword123",
  "role": "operator"
}
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `username` | string | yes | Unique username matching `^[A-Za-z0-9_-]{1,64}$`, other than the reserved `prefixdctl`, `anonymous` and `mtls-client` (any case) |
| `password` | string | yes | 8–256 UTF-8 bytes |
| `role` | string | yes | `admin`, `operator`, or `viewer` |

**Response (201 Created):**

```json
{
  "operator_id": "uuid",
  "username": "jsmith",
  "role": "operator",
  "created_at": "2026-01-18T10:30:00Z",
  "created_by": "admin",
  "last_login_at": null
}
```

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | Invalid username or role, or password outside 8–256 UTF-8 bytes |
| 401 | Not authenticated, or the session ended before the operator was saved |
| 403 | Not an Admin session (every token, mTLS client and `none` mode is refused) |
| 409 | Username already exists |

The insert and its `operator.create` audit row are written in one transaction; a
failed audit write rolls back the account. The target type is `operator`, the
target ID is the new operator's ID, details hold `username` and `role`, and the
actor is the signed-in Admin's username. `prefixdctl operators create` writes
the same row with actor `prefixdctl`. The row never records the password or its
hash.

### Delete Operator

```http
DELETE /v1/operators/{id}
```

**Response (204 No Content)**

This does not close WebSocket connections that are already open. A local
account's connection has no end time, so see
[live event feeds](../how-to/oidc.md#live-event-feeds) to end it safely.

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | Cannot delete self |
| 403 | Not an Admin session (every token, mTLS client and `none` mode is refused) |
| 404 | Operator not found |
| 409 | The last local Admin cannot be deleted; directory accounts do not count |

Deleting an operator writes an `operator.delete` audit row in the same
transaction, targeting type `operator` and the deleted operator's ID, with
`username` and `role` in details and the signed-in Admin's username as actor.

### Change Password

```http
PUT /v1/operators/{id}/password
Content-Type: application/json
```

**Request:**

```json
{
  "current_password": "oldpassword123",
  "new_password": "newsecurepassword123"
}
```

**Fields:**

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `current_password` | string | required for self-change, optional for admin reset | Current password. Must match the operator's existing password when changing own password. Ignored for admin resets of other operators. |
| `new_password` | string | yes | New password, 8–256 UTF-8 bytes. |

Admins can reset another operator's password without supplying the current password. Non-admins can only change their own password. Changing your own password requires `current_password`, for Admins too; it is verified against the password hash the session signed in with. If that password has changed since, the request gets `401`.

**Response (204 No Content)**

**Error Responses:**

| Status | Reason |
|--------|--------|
| 400 | New password outside 8–256 UTF-8 bytes or incorrect current password |
| 401 | Not authenticated, or the session ended before the password was saved |
| 403 | Not a session (every token, mTLS client and `none` mode is refused), or a non-admin session changing another operator's password |
| 404 | Operator not found |

A password change or Admin reset writes an `operator.password_change` audit row
in the same transaction, targeting type `operator` and the operator's ID, with
`username` and `self` (`true` for a self-change, `false` for an Admin reset) in
details. The actor is the signed-in account for a self-change or the Admin for
a reset. The row never records a password, password hash or session ID.

## Directory Accounts (Admin Session Only)

These are the people who have [signed in through the directory](../how-to/oidc.md).
Both routes need a signed-in Admin session. The list holds personal data, so it is
stricter than `GET /v1/operators`: every API token, mTLS client and `none` mode
gets `403`, admin tokens included.

### List Directory Accounts

```http
GET /v1/sso-accounts
```

**Response:**

```json
{
  "accounts": [
    {
      "account_id": "6f1c0f0e-6d0b-4c5f-9a55-2f1f4f0f7a10",
      "actor": "oidc:6f1c0f0e-6d0b-4c5f-9a55-2f1f4f0f7a10",
      "issuer": "https://sso.example.org/realms/network",
      "subject": "248289761001",
      "display_name": "jsmith",
      "first_login_at": "2026-12-01T08:00:00Z",
      "last_login_at": "2026-12-02T08:00:00Z",
      "deleted_at": null
    }
  ],
  "count": 1
}
```

| Field | Description |
|-------|-------------|
| `actor` | The permanent audit ID, used in audit entries, `created_by` and similar fields |
| `issuer`, `subject` | Together, they identify the account |
| `display_name` | The name from the latest sign-in, or null. Users may be able to choose it |
| `deleted_at` | When the account was deleted, or null. A sign-in that starts after the deletion clears it |

Deleted accounts stay in the list, so their audit entries can still be matched.
There is no `role` field, because each sign-in has its own role.

### Delete Directory Account

```http
DELETE /v1/sso-accounts/{id}
```

**Response (204 No Content)**

Ends every sign-in for the account on all controllers that share the database, and
deletes its notification preferences. It does not close WebSocket connections that
are already open; each one closes when its session would have ended. API tokens
and local accounts the user created keep working.

Sign-ins that started before the deletion cannot use the account again, even if
a newer sign-in has reactivated it. **Deletion is not a ban.** A user who still has
a mapped group can start a new sign-in and gets the same account. [Remove access at the identity provider
first](../how-to/oidc.md#remove-access).

| Status | Reason |
|--------|--------|
| 400 | Cannot delete your own account |
| 401 | Not authenticated |
| 403 | Not an Admin session |
| 404 | Unknown or already deleted account |
| 503 | Controller is in standby |

Deleting a directory account writes an `sso_account.delete` audit row in the
same transaction, targeting type `sso_account` and the account's permanent audit
ID `oidc:<account_id>`, with empty details and the signed-in Admin's username as
actor. The issuer and subject stay in the Admin-only directory account list.
A first sign-in writes `sso_account.create`, and a sign-in that reactivates a
deleted account writes `sso_account.restore`; see
[account actions](#account-actions).

---

## Operational Endpoints

### Local FlowSpec Inventory

```http
GET /v1/speaker/routes
Authorization: Bearer <token>
```

Requires the configured authentication; viewer sessions may read it. This
read-only endpoint is available in dry-run and standby, without an active
controller fence or mitigation database query. It observes the selected
speaker directly, without a health preflight or a route mutation.

Every successful response includes `read_at`, the controller's RFC 3339
timestamp just before it started reading the speaker. Compare it with a
mitigation's `created_at`, not the time the response arrived. A read can
start while the announcement is still in flight.

**Response (200):**

```json
{
  "backend": "rustbgpd",
  "read_at": "2026-12-21T09:15:00.5Z",
  "observation_scope": "retained_local_flow_spec_intent",
  "routes": [
    {
      "nlri": {
        "dst_prefix": "203.0.113.10/32",
        "src_prefix": "198.51.100.0/24",
        "protocol": 17,
        "dst_ports": [443]
      },
      "actions": [{ "action_type": "police", "rate_bps": 125000 }],
      "owner": "<injection-owner>"
    }
  ]
}
```

This is the complete local **FlowSpec** inventory for IPv4 and IPv6, including
untracked rules. It excludes unicast routes and blackholes. The match, actions
and rate in bits per second are preserved; `owner` is present for owned rules
and omitted for unleased rules. Optional source-prefix, source-port, fragment
and packet-length matches retain their existing JSON representation.
Each action `action_type` is `discard`, `police` or `mark`; blackhole is not a
FlowSpec action.

| `observation_scope` | Meaning |
| --- | --- |
| `retained_local_flow_spec_intent` | rustbgpd's retained local injection intent |
| `accepted_local_flow_spec_rib` | GoBGP's accepted local RIB after import policy |
| `adapter_local_flow_spec` | Mock or custom adapter's local read-back |

None of these observations proves selected RIB state, export, router receipt
or enforcement. A successful empty observation returns `routes: []`. A failed
or partial inventory returns no routes, rather than presenting it as empty.

| Status | Meaning |
| --- | --- |
| 401 | Authentication required |
| 501 | `speaker_observation_unsupported`: local FlowSpec observation is unsupported by this speaker |
| 502 | `speaker_observation_failed`: local FlowSpec observation failed or the speaker did not answer within 3 s; inventory is unavailable |

One 3-second deadline covers the whole read, every address family included.
When it passes, the response is `502` and its `error` says the speaker did not
answer in time; no partial inventory is returned. Retry the read later. The
501 and 502 responses use the [error format](#error-responses) and omit
upstream diagnostic details. See also
[`prefixdctl speaker list-routes`](cli.md#speaker-routes).

### Health Check (Public)

```http
GET /v1/health
```

Lightweight liveness check. No authentication required. Does not query the
database or selected speaker, and ignores any session cookie, so it answers the
same way while PostgreSQL is down. In the examples below, `<prefixd-version>` is
the running controller's package version; `auth_mode` reflects its configured
mode.

**Response:**

```json
{
  "status": "ok",
  "version": "<prefixd-version>",
  "auth_mode": "none"
}
```

| Field | Description |
|-------|-------------|
| `status` | Always `"ok"` if the daemon is running |
| `version` | Controller (prefixd) version |
| `auth_mode` | Authentication mode: `none`, `credentials`, `mtls` |

### Readiness (Public)

```http
GET /v1/ready
```

Public readiness for load balancers and detector routing. No authentication is
required, and it does not query the database or speaker or read a session
cookie. The response is
`{"status": "ready"}` on success. A `503` adds `code` (`standby` for
`standby`, `shutting_down` for `draining`); the first matching row applies:

| Status | HTTP | Meaning |
|--------|------|---------|
| `standby` | 503 | Another controller holds this POP's fence ([ADR 042](../adr/042-controller-fence.md)) |
| `draining` | 503 | A shutdown signal arrived; the controller still holds the fence until it exits |
| `ready` | 200 | This controller holds the fence and accepts mutations |

Standby and draining controllers refuse detector events, so route detector
events and operator writes only to a ready controller. Draining begins before
any other shutdown step, so set the load balancer's readiness check interval
shorter than `shutdown.drain_timeout_seconds`. `GET /v1/health` stays liveness:
it returns `200` for standby and draining controllers too.

### Automation Pause

Pause stops automatic mitigations at this controller's POP without a restart
([ADR 039](../adr/039-pause-automated-mitigations.md)). Use it when a detector
sends bad data. In the dashboard, an Admin pauses and resumes under
**Settings → System**, which always asks for a reason.

| Endpoint | Role | Purpose |
|----------|------|---------|
| `GET /v1/automation` | Viewer | Read the state; also on a standby controller |
| `POST /v1/automation/pause` | Admin | Pause; `reason` is required; optional `expected_revision` |
| `POST /v1/automation/resume` | Admin | Resume; `reason` is optional; optional `expected_revision` |
| `GET /v1/automation/review` | Viewer | What the pause held back; read it before resume |

```http
POST /v1/automation/pause
Authorization: Bearer <token>
Content-Type: application/json

{ "reason": "detector counts mirrored traffic twice" }
```

```json
{
  "state": "paused",
  "revision": 1,
  "paused_at": "2026-12-20T10:30:00Z",
  "paused_by": "token:noc-admin",
  "reason": "detector counts mirrored traffic twice",
  "changed": true,
  "durable": true,
  "local_drain": "finished"
}
```

**While paused**, every detector ban is stored with the outcome `paused` and
answers with the status `paused`: `202` on `/v1/events` and
`/v1/signals/fastnetmon`, and a normal result item on the batch route (`202` or
`207`) and on the Alertmanager and webhook routes (`200`). It creates no rule, extends no rule and clears
no deferred unban. This includes detector blackholes. Corroborating signals are
still cached and joined to open groups, and count for bans after resume, but no
group that a ban at this POP joined becomes corroborated during the pause. A
group of other POPs only is not held.

**Everything else continues:** detector unbans and their hold, TTL expiry,
reconciliation, lease renewal, scrubber diversions, the safelist, and manual
creation, extension and withdrawal, also of blackholes. Existing rules stay until
they expire or are withdrawn, and detectors no longer extend them.

**The answer.** `durable: true` means that the pause is committed in PostgreSQL:
no later admission passes it, and it holds across a restart and a failover. A
`503` confirms nothing; read `GET /v1/automation` and repeat the request. A
repeat changes nothing, returns `changed: false` and keeps the first time, actor
and reason. `local_drain` is separate. After the commit, the request waits up to
10 seconds for a ban that this controller had already started. `finished` means
that none is left; `unknown` means that the wait ended, the controller lost its
fence or the state changed again. A rule that was committed before the pause can
still be announced, and reconciliation still repairs it.

**An event that a pause interrupts.** Rules admitted before the pause stay, and
the answer is a partial result with a `warning`. A ban that read its state before
a pause and a resume gets `503`; its resend is admitted.

**The request.** A pause needs a JSON body with `reason`: without it the answer is
`422`, and without a JSON content type `415`. A resume takes an optional `reason`,
or is sent without a body and without a content type. A body without a JSON
content type gets `415`; `Content-Type: application/json` with an empty body
gets `400`. A reason is nonblank text of at most 1,024 UTF-8
bytes without NUL, or the answer is `400`. Any other field, such as `pop`, gets
`422`.

Both requests also accept an optional integer `expected_revision`, normally the
`revision` from `GET /v1/automation` (or the previous answer). The controller
checks it under the control row's lock before writing: when the stored revision
differs, the answer is `409` with code `conflict_automation_revision` and
nothing is written or audited. This precedes the repeat rule, so a stale
revision is refused even when the POP already has the requested state. Without
`expected_revision`, the request behaves as before: it applies to the current
row, and a repeat answers `changed: false` without an audit entry.

A change writes a `pause_automation` or `resume_automation` audit entry in the
same transaction, with the POP as its target. A repeat that changes nothing
writes no entry. `state` is `unknown`, with `503` and `code: "automation_state_unavailable"`
from `GET /v1/automation`, when the database cannot answer; detector bans then
also get `503` and store nothing. `paused_by` and `reason` need the Operator
role. There is no end time. The requests take no `pop`: each controller pauses
its own POP, and a token that is bound to another POP is refused.

**Review before resume.** `GET /v1/automation/review` adds to the state:

| Field | Meaning |
|-------|---------|
| `paused_events_total`, `paused_events` | Ban events that this pause recorded; the list has the newest 100 |
| `active_mitigations` | Mitigations still active at this POP |
| `expiring_soon` | Active mitigations that expire within 15 minutes |
| `deferred_unbans` | Active mitigations whose detector unban waits for the end of its hold |
| `unprotected_attacks_total`, `unprotected_attacks` | Rules of [open attacks](#open-attacks) that ended during this pause; the list has the 100 that ended last. Each entry has `event_id`, `source`, `victim_ip`, `vector`, `opened_at`, `mitigation_id` and `rule_ended_at`, and the `match`, `action_type` and `rate_bps` that a manual mitigation needs. A rule past its deadline counts as ended |
| `notice` | What resume does not do |

Resume does not act on the listed events. An attack that is still running under
one of those event IDs **does not come back by itself**. That includes an
Alertmanager alert that keeps its `fingerprint` and `startsAt`. Create a manual
mitigation, or have the detector start a new episode with a new ID.

### FlowSpec bring-up (authenticated)

`GET /v1/doctor` requires Viewer access to this POP, like health detail. It
takes no target or POP parameter. Missing credentials return `401` when
required. Ingest tokens and wrong-POP credentials return `403`. Authentication
that exhausts the five-second request budget returns `503` without a report.
Doctor does not update a token's `last_used_at` or refresh, save or delete
sessions. A stale session is refused without changing its cookie or record.

A completed report returns `200`, even on standby or when a check fails.
`schema_version` is `1`. The report includes `pop`, `backend`, `mode`,
`checked_at` (RFC 3339), `leased_flowspec`, `result` and `checks`. Each check
has `check`, `state`, `reason` (a code) and `observed_at` (RFC 3339 or null).
Depending on the check it can include `peer`, `admin_state`, `family`, `mitigation_id`,
`version`, `minimum` or `count`. Versions are numeric `major.minor.patch`
strings. A failed read has no count. `result` is `fail` if any check fails,
otherwise `unobserved` if any evidence is missing, otherwise `pass`.

`uptime_seconds` and `detector_watches` use the controller clock and the
same fields as authenticated health detail. Each watch adds a
`detector_heartbeat` check with `source`, in source order. A quiet detector
can pass with no attack reports. Silence or stale traffic fails the check.
Waiting for a beat or for counters to advance is unobserved. So are standby,
loss of ownership during the read and token-store failure. The last three
clear the ages in the report and leave `observed_at` null. No check is
added for an empty list. Older controllers omit the list.

- `controller`, `database`, `fence` and `lease` describe local readiness,
  storage, continuous ownership and lease evidence. `lease` reports a check,
  not a copy of the state: `expired` requires a complete speaker read that
  confirmed the held generation is no longer live. An elapsed local estimate
  is unobserved `estimate_lapsed` unless renewal is independently overdue.
  Failed or malformed reads fail `read_failed`, timeouts fail `timeout`, and
  unsupported reads are unobserved `unsupported`. A successful read can still
  fail `stale` after a handoff or loss of the held generation, or `consumed`
  when no safe time remains. Confirmed `expired` takes precedence over stopped, overdue and
  missing-generation failures; those precede uncertain evidence. Standby and
  dry-run remain unobserved. A blackhole lease alone does not cover FlowSpec.
  Standby fails `fence` and cannot attest to current exports.
- `speaker`, `version`, `roster` and `peer` distinguish daemon health from
  session state. Only `peer` checks include the optional `admin_state` field.
  Its values match [health detail](#health-detail-authenticated). A disabled
  peer still has reason `admin_disabled`, regardless of who disabled it.
  `scope` identifies enabled peers configured for each
  FlowSpec family. `family` checks negotiation only for those peers.
  `vpn_coverage` checks for a negotiated path per configured VPN family.
- `inventory` counts retained local rustbgpd rules or accepted local GoBGP
  paths. Neither proves export. GoBGP version, scope, negotiation, lease and
  export are unobserved.
- `export` uses reconciliation evidence for active, unexpired FlowSpec rules
  in this POP, excluding dry-run origins. `committed` means post-policy
  Adj-RIB-Out, not receipt or enforcement. A withheld rule fails with a
  reason such as `export_policy` or `family_not_negotiated`. Missing rules,
  pending export, changed sessions, historical evidence and observations
  older than two reconciliation intervals cannot pass. A reconciliation
  budget cutoff is `unobserved` (`export_budget_exhausted`).
  On `read_failed` or `export_budget_exhausted`, `observed_at` is the last
  successful export read for that rule, or `null` if none succeeded.

Reads run concurrently, without a routing write or lease renewal. Each has
three seconds (two for daemon health). Its own timeout fails the read;
a shorter remaining request budget gives `unobserved` (`deadline_exceeded`).
Dependent facts stay unobserved. These observations are not atomic.

`peer` uses canonical IP spelling and keeps the zone of a scoped address.
An interface-only peer is `interface:NAME`. Interpret `reason` with `state`:
a failed probe can leave a dependent check unobserved with the same reason.

| Check | Reason codes |
|---|---|
| Reads and dependent checks | `unsupported`, `binding_mismatch`, `read_failed`, `timeout`, `deadline_exceeded` |
| `controller`, `database`, `fence` | `ready`, `draining`, `binding_mismatch`, `readable`, `active`, `standby`, `fence_lost` |
| `detector_heartbeat` | `detector_current`, `detector_waiting`, `detector_silent`, `detector_traffic_waiting`, `detector_traffic_stale`, `standby`, `fence_lost`, `credential_store_unavailable` |
| `lease` | `disabled`, `standby`, `not_renewing`, `no_generation`, `missing_generation`, `live`, `estimate_lapsed`, `expired`, `renewal_failing`, `renewal_overdue`, `renewal_stopped`, `stale`, `consumed` |
| `speaker`, `version` | `healthy`, `unhealthy`, `list_peer_complete`, `supported`, `too_old`, `unparsable` |
| `roster` | `complete`, `empty`, `no_enabled_peers` |
| `peer` | `established`, `admin_disabled`, `idle`, `connect`, `active`, `opensent`, `openconfirm`, `max_prefix_latched`, `session_crash_latched`, `pfx_ct`, `admin_state_unknown` |
| `scope`, `family`, `vpn_coverage` | `scope_unread`, `intended`, `not_configured`, `not_established`, `negotiation_unavailable`, `negotiated`, `family_not_negotiated`, `no_intended_peer`, `coverage_unknown`, `no_negotiated_path` |
| `inventory` | `retained_intent`, `accepted_local_rib`, `readable` |
| `export` evidence | `committed`, `pending`, `not_established`, `no_local_route`, `no_eligible_rule`, `no_intended_peer`, `invalid_rule`, `scope_unread`, `missing_session`, `not_observed`, `export_budget_exhausted`, `stale`, `historical`, `standby`, `fence_lost` |
| `export` disposition reasons | `no_established_peer`, `export_policy`, `family_suppressed`, `family_not_negotiated`, `not_selected`, `outbound_prefix_limit`, `exact_export_rejected`, `export_rule`, `pending`, `selection_deferred`, `mixed`, `other` |

A `lease` check passes as `live` only for a held generation with positive
remaining time and healthy renewal. Confirmed expiry fails as `expired`.
Failed `unknown` evidence is `read_failed`, a timed-out confirmation read is
`timeout`, and an unsupported read is unobserved `unsupported`. A `live`
snapshot with a zero or missing countdown is unobserved `estimate_lapsed`, and
an elapsed local estimate alone never fails as `expired`.

See [the CLI](cli.md#doctor) and [ADR 041](../adr/041-doctor.md).

### Health Detail (Authenticated)

```http
GET /v1/health/detail
Authorization: Bearer <token>
```

Full operational health using the configured authentication mode. The request
and response below illustrate an API token in credentials mode, which a session
cookie can replace; native mTLS requires a client certificate. `none` requires
no credentials. An ingest token gets 403.

In credentials mode, an unreadable token store returns `503` (`lookup_unavailable`) with
`credential store unavailable; retry`, without operational details. A
corrupt token record, such as a value that will not decode, returns `500`.
A token
can authenticate during an isolated session-store failure only if the token
store remains readable. A database failure loading a session cookie or its
user returns `503`. Public liveness at `/v1/health` remains available; unknown
paths return `404` without loading a session.

The controller waits at most **5 seconds** for health detail, including
authentication and session storage. If that deadline expires it returns `503`
(`lookup_unavailable`) without operational details. After authentication, peer, database and scrubber
reads run concurrently with a three-second limit alongside the two-second
daemon probe. A timed-out observation degrades an active controller.
`active_mitigations` is `null` if the database read fails or times out. Only
a successful count can report zero. GoBGP RPC failures report the operation
and gRPC code, not the remote message.

`mode` is the configured controller operation mode, `dry-run` or `enforced`.
`database` is `connected` when the mitigation count succeeds, or
`error: unavailable` if it fails or times out.

`version` is the package version. `build` identifies the controller binary, not
the dashboard or BGP speaker. Only health detail includes it. Older controllers
omit the object.

| Field | Meaning |
|-------|---------|
| `build.channel` | `release` for a clean build stamped with the matching release tag and a commit, `main` for a main build, `dev` for other development builds, or `unknown` without a recognized ref |
| `build.commit` | First 12 lowercase hexadecimal digits of the source commit, or `null` if unavailable |
| `build.dirty` | `true` for local changes, `false` for a clean tree, `null` if unknown |

These values are self-reported, not a signature check. Missing metadata does
not degrade health. Public liveness and update checks still use the package
version alone.

`schema.applied` is the highest version recorded in `schema_migrations`.
Each request reads it first, then the mitigation count, on one bounded
connection under the same deadline. A failed count still reports the version,
and a failed version read still allows the count. A version read that blocks
until the deadline leaves the count unavailable too. An empty table, failed
read or timeout returns `null`, never the
binary's version. `schema.expected` is the latest migration embedded in the
running controller. Equal numbers do not prove every earlier migration is
present. A mismatch or unknown applied version degrades an active controller.
A standby reports both fields but keeps `status: standby` and empty `reasons`.
Neither public health nor readiness reports schema information.
Lease states `renewal_failing`, `estimate_lapsed`, `unknown` and confirmed
`expired`, or `renewal_overdue: true`, make the top-level `status` `degraded`
unless a successful intent read confirmed that no owned leased mitigation
remains. A lost controller fence takes precedence and reports `standby`. The
dashboard uses this response for one top-bar warning: standby before dry-run
before a lease warning (renewal failing or overdue, estimate elapsed, unknown,
confirmed expired, standby or not renewing). It subtracts local receipt age
from the approximate countdown and replaces failed or stale reads (older than
15 seconds) with an unavailable or stale warning. Public liveness remains
unchanged.

**Illustrative response with rustbgpd:**

```json
{
  "status": "healthy",
  "mode": "enforced",
  "version": "<prefixd-version>",
  "build": {"channel": "main", "commit": "faa8f701847f", "dirty": false},
  "pop": "iad1",
  "uptime_seconds": 86400,
  "bgp_sessions": {
    "172.30.30.3": "established",
    "172.30.31.3": "established"
  },
  "active_mitigations": 12,
  "database": "connected",
  "schema": {"applied": 32, "expected": 32},
  "withdrawal_backlog": {
    "status": "observed",
    "pending": 1,
    "oldest_age_seconds": 92.3
  },
  "automation": {
    "state": "active",
    "revision": 0
  },
  "operations": {
    "status": "ok",
    "incidents": []
  },
  "gobgp": {
    "status": "connected"
  },
  "speaker": {
    "backend": "rustbgpd",
    "vpn_families": [
      {"family": "ipv4", "status": "supported", "observed_at": "2026-10-18T12:00:00Z"}
    ],
    "capabilities": {
      "rule_reader": true,
      "peer_observer": true,
      "daemon_health": true,
      "blackhole": true,
      "blackhole_lease": true,
      "blackhole_export": true,
      "flowspec_export": true,
      "flowspec_match": {
        "source_prefix": true,
        "source_ports": true,
        "icmp_type": true,
        "icmp_code": true,
        "fragment": true,
        "packet_length": true,
        "tcp_flags": true
      }
    },
    "detector_unleased": false,
    "lease": {
      "owner": "prefixd.iad1.3f9c2a7b1e04d5c6",
      "lease_seconds": 60,
      "state": "live",
      "generation": {"incarnation": 1311768467294899695, "sequence": 4},
      "remaining_seconds": 40,
      "renewal_overdue": false,
      "has_leased_intent": true,
      "last_renewal_at": "2026-10-18T12:00:00Z",
      "last_renewal_result": "success",
      "renew_until": "2026-10-18T12:30:00Z"
    },
    "blackhole_exports": {
      "historical": false,
      "observed_at": "2026-10-18T12:00:00Z",
      "blackholes": 2,
      "counts": {"committed": 3, "withheld": 1, "pending": 0},
      "errors": 0,
      "no_local_route": 0,
      "unexported": []
    },
    "flowspec_exports": {
      "historical": false,
      "observed_at": "2026-10-18T12:00:00Z",
      "rules": 1,
      "counts": {"committed": 1, "withheld": 0, "pending": 0},
      "errors": 0,
      "no_local_route": 0,
      "unexported": []
    },
    "daemon": {
      "status": "observed",
      "version": "<rustbgpd-version>",
      "uptime_seconds": 43200,
      "ready": true,
      "observed_at": "2026-10-18T12:00:00Z"
    }
  },
  "router_sessions": {
    "status": "observed",
    "configured": 2,
    "disabled": 0,
    "established": 2,
    "admin_state": {
      "172.30.30.3": "enabled",
      "172.30.31.3": "enabled"
    },
    "down": []
  },
  "reasons": [],
  "auth_mode": "credentials"
}
```

| Status | Meaning |
|--------|---------|
| `healthy` | Database and supported observations succeeded; observed daemon is ready; no entry in `reasons` |
| `degraded` | At least one entry in `reasons`: database/observation failure, daemon not ready, historical or stale export evidence, an active route committed to no Established peer, FlowSpec export read/no-local-route failure, lease failure/overdue, active enforced non-dry-run mitigations with an enabled router session not Established, or an applied schema version that differs from the expected one or cannot be read |
| `standby` | Another controller holds this POP's fence; this one mutates nothing (overrides the other values); `reasons` is empty |

`reasons` is always present as a list of `{code, message}` entries; it is empty
unless `status` is `degraded`, and `status` is `degraded` exactly when the list
is non-empty. Each active degraded condition adds one entry, in the order of
the table below; schema codes come last so they never hide an enforcement
problem from a client that shows only the first. Messages contain
operator guidance and a field or log to inspect, never speaker error text,
credentials or URLs. Stable codes:

| Code | Condition |
| --- | --- |
| `database_unavailable` | The bounded active mitigation count read failed or timed out; see `database`. |
| `scrubbers_unavailable` | Enabled scrubber profiles could not be read before the deadline; see `speaker.scrubbers_unavailable`. |
| `peer_observation_failed` | The fresh router peer read failed or timed out; see `gobgp`. |
| `daemon_observation_failed` | The speaker daemon metadata read failed; see `speaker.daemon`. |
| `daemon_not_ready` | The observed daemon reported `ready: false`; see `speaker.daemon.ready`. |
| `blackhole_export_historical` | Blackhole export evidence is historical or stale because a listed peer left Established after it was read. |
| `blackhole_export_error` | A blackhole export read failed or was incomplete; see `speaker.blackhole_exports.errors`. |
| `blackhole_export_unexported` | An active blackhole is committed to no Established peer; see `speaker.blackhole_exports.unexported`. |
| `upstream_blackhole_not_sent` | A live blackhole with [transit providers](#blackhole-at-transit-providers) was not `sent_to_edge_router` for every selected provider in the last pass, or that pass could not read it; see `upstreams` in the mitigation detail. A rule that no pass has seen yet does not count. The reason is as of the last pass, so it can stay for one reconciliation interval after the rule ended. |
| `flowspec_export_historical` | FlowSpec export evidence is historical or stale because a listed peer left Established after it was read. |
| `flowspec_export_error` | A FlowSpec export read failed or was incomplete; see `speaker.flowspec_exports.errors`. |
| `flowspec_export_no_local_route` | The speaker holds no local FlowSpec route for an active rule; see `speaker.flowspec_exports.no_local_route`. |
| `flowspec_export_unexported` | An active FlowSpec rule is committed to no Established peer; see `speaker.flowspec_exports.unexported`. |
| `lease_renewal_failing` | The injection lease is `renewal_failing`; see `speaker.lease`. |
| `lease_estimate_lapsed` | The local injection lease estimate elapsed and speaker confirmation is pending; see `speaker.lease`. |
| `lease_expired` | A complete speaker read confirmed the held injection lease generation is no longer live; see `speaker.lease`. |
| `lease_unknown` | Lease confirmation failed, timed out, was malformed or stale, or is unsupported; see `speaker.lease`. |
| `lease_renewal_overdue` | Lease renewal is overdue; see `speaker.lease.renewal_overdue`. |
| `router_session_down` | The controller is active and enforced, has active non-dry-run mitigations for its own POP, read peer sessions successfully, and at least one enabled router peer is not Established; see `router_sessions.down`. |
| `schema_mismatch` | `schema.applied` is higher or lower than `schema.expected`. Check the database and controller versions before restarting. |
| `schema_unavailable` | No migration was recorded or the bounded schema read failed or timed out. |

`router_sessions` summarizes the fresh peer read already performed for
`bgp_sessions`; health adds no second peer RPC and keeps the same three-second
after-authentication budget. `status` is `observed` (read succeeded), `no_peers`
(configured count is zero), `unknown` (peer observation is not supported by the
speaker) or `error` (the read failed or timed out). Counters `configured`,
`disabled` and `established` are absent for `unknown` and `error`, never zero.

`router_sessions.admin_state` uses the same peer names as `bgp_sessions`,
including scoped IPv6 addresses. It covers the full roster, not just `down`.
It is `{}` for `no_peers` and absent for `unknown` or `error`. Older
controllers omit it. A value of `unknown` for one peer means the speaker
reported an unrecognized administrative state, not that the read failed.

| Administrative state | Meaning |
|---|---|
| `enabled`, `unspecified` | Use the session FSM to determine availability. |
| `operator_disabled`, `config_admin_down` | A rustbgpd operator disabled the peer at runtime or the configuration holds it down, respectively. |
| `admin_disabled` | GoBGP reports a disabled peer without distinguishing the source. |
| `max_prefix_latched`, `session_crash_latched` | rustbgpd holds the peer down after a prefix limit or session crash. |
| `pfx_ct` | GoBGP holds the peer down at the prefix-count limit. |
| `unknown` | Count the peer as down, with reason `admin_state_unknown`. |

`configured` counts configured live peers; `disabled` counts peers an
administrator disabled and excludes them from `down` and from the session-down
condition; `established` counts enabled Established peers that are not held
down. `down` is always a sorted list (capped at 32) of `{peer, state}` for
enabled peers that are not Established or are held down; an optional
`description` is included when the backend reports one. The state is the FSM
state, or the latch/hold or unknown name `max_prefix_latched`,
`session_crash_latched`, `pfx_ct` (`ADMIN_STATE_PFX_CT`) or
`admin_state_unknown`, which count as down, not disabled, even while the FSM
reports Established. `bgp_sessions` keeps the raw FSM state. rustbgpd reports
`NeighborState.admin_state` (`OPERATOR_DISABLED` and `CONFIG_ADMIN_DOWN` are
disabled; `MAX_PREFIX_LATCHED` and `SESSION_CRASH_LATCHED` are down;
`UNSPECIFIED` is treated as enabled), ignores retention-only rows, and supplies
description and `uptime_seconds`. GoBGP uses `PeerConf.admin_down` and
`PeerState.admin_state` (`ADMIN_STATE_DOWN` disabled; `ADMIN_STATE_PFX_CT`
down), with `PeerConf/PeerState.description` and `TimersState.uptime`; a
configured peer that never came up is simply a non-Established row. Missing
optional backend fields never invent a disabled state.

`router_session_down` is added only when this controller holds the fence, its
configured mode is `enforced`, the same bounded count read found at least one
active non-dry-run mitigation for this controller's POP (`pop`), the fresh peer
read succeeded, and an enabled peer is not Established (one of several is
enough). `active_mitigations` stays global across POPs. With no active
non-dry-run mitigations for this POP, `status` does not change, but
`router_sessions` still reports
`established: 0` and the down peers; **Settings → System** in the dashboard says "No router is connected" and
`prefixdctl status` "No router session established" when enabled peers
exist but none is Established. Standby reports `standby` with empty `reasons`;
dry-run and no-peer configurations do not add `router_session_down`.

`protection_warnings` lists warnings for an empty inventory or customers
whose addresses in one family are all safelisted. `[]` means neither condition
holds. `null` means coverage is unknown. These warnings do not change
health status, readiness or public liveness.

`playbook_ttl_warnings` lists strings naming loaded playbooks whose FlowSpec
first step would fail the running TTL or total lifetime limits, including
observing playbooks. These warnings do not change `status` or readiness.
A repeat ban cannot use an out-of-bounds step to refresh a live FlowSpec
rule. The rule reports `ttl_out_of_bounds` just as on creation.

`observing_playbooks` lists the loaded playbooks that only
[observe](configuration.md#observe-a-playbook-before-enforcing-it) and install
no rules. It does not change `status`.

`detector_watches` lists watched sources by name, or `[]` when off. Each
entry has `source`, `interval_seconds`, `watch_elapsed_seconds` and
`last_heartbeat_age_seconds` (null before the first receipt). `liveness` is
`waiting`, `current`, `silent` or `unknown`. `traffic` is `not_monitored`,
`waiting`, `current`, `stale` or `unobserved` during silence or loss of
observation. `traffic_age_seconds` adds elapsed time to the last numeric
age and stays null without evidence. At the interval limit a gap is overdue.
`reset_reason` is null during observation, `standby` or
`credential_store_unavailable` while elapsed time and ages are unavailable.
These observations do not affect `status` or readiness. `silent` and `stale`
open an operational incident on an enforced controller.

`open_attacks` has `sources`, which maps each source to its effective
[`reports_end`](configuration.md#open-attacks), and `max_age_seconds` with
`police` and `discard`. It does not change `status`.

`automation` is this POP's [pause state](#automation-pause): `active`, `paused`
or `unknown` when the read failed. A pause is a choice, not a fault: it does not
change `status` and adds no entry to `reasons`. The `PrefixdAutomationPaused`
alert reports a pause that lasts. `paused_by` and `reason` need the Operator
role.

`operations` is the active enforced controller's operational incident state for
this POP.

- `ok`: within the last 15 seconds, the incident evaluator finished a step in
  the current fence tenure that read every supported input, and none confirmed
  a degradation. No incident is open. A speaker without peer observation is a
  supported state, not a missing input. For the inputs themselves, see
  `withdrawal_backlog`, `router_sessions` and `reasons`.
- `degraded`: one or two incidents are open (at most one per class).
  `incidents` lists them ordered `controller`, then `detector`; each entry
  carries its UUID (`incident_id`), `pop`, `kind` (`controller` or `detector`),
  active `causes` and timestamps. `incidents` is empty unless `status` is
  `degraded`.
- `unknown`, with a `reason`:
  - `read_failed`: the bounded incident read failed or timed out.
  - `not_confirmed`: no clean evaluator step within 15 seconds. The step has
    not run yet in this tenure, failed or stalled; an input it needs was not
    read (a failed or stale withdrawal sample, a speaker observation failure,
    a stale or failing reconciliation stream, an armed peer with an
    unrecognized admin state, or the token store that heartbeats need); or a
    pending-withdrawal or armed-router-session degradation is inside its
    confirmation hold. Evidence the evaluator cannot read neither opens nor
    clears an incident.
  - `detector_waiting`: the last step, within 15 seconds, was clean except for a
    detector watch without evidence yet, for example one that waits for its
    first heartbeat. That is normal for up to the watch's interval after a
    start, a takeover or a new watch.
- `not_evaluated`: a standby, dry-run mode, or before the first reconciliation
  pass of the current tenure.

`causes` contains `withdrawal_pending`, `speaker_observation`,
`reconciliation_failing`, `router_session_down`, `detector_silent` and/or
`detector_traffic_stale`. When `router_session_down` is active, each incident
entry may also include an optional `detail` string listing the count and up to
32 sorted confirmed-down peer addresses (with descriptions when present) and
any latch state (`max_prefix_latched`, `session_crash_latched`, `pfx_ct`);
ordinary BGP states stay in `router_sessions`. `detail` updates when peer
membership or latch state changes without sending a new alert. `causes` never names a source or peer; read `detector_watches` or
`router_sessions` for live detail. An incident is kept
across restarts and failover. It
resolves only after positive evidence for every cause over the recovery hold.

`withdrawal_backlog` reports this controller's POP, read through the same backlog
query as the scheduler's withdrawal sample. `status` is `observed` when the read
succeeds, with `pending` requests and the age in seconds of the oldest pending
request (`0` for an empty queue), and `unknown` when the ledger cannot be read
(including when the pool has no spare capacity). `unknown` omits `pending` and
`oldest_age_seconds` and does not by itself make the overall status `degraded`;
it is never reported as zero or null. Public `/v1/health` liveness is unchanged.

`speaker` is additive metadata: backend identity plus observation availability.
Older daemons may omit it. Capabilities do not report recent read success or
rule delivery. `blackhole` reports the unicast blackhole adapter and
`blackhole_lease` its owner-scoped injection lease
([ADR 027](../adr/027-blackhole-mitigations.md)); both are false when absent.
`flowspec_match` reports which match components the speaker encodes: source
prefixes, the [amplification matches](../adr/028-amplification-matches.md), TCP
flags and exact ICMP type and code values. Each is false when absent. Manual
requests can select all these components;
playbooks select amplification components only. `detector_unleased` is true
when enforced detector blackholes run without the injection lease
(`blackhole.enabled`, a nonempty `blackhole.detector_sources` and either
`blackhole.leased` off or `blackhole_lease` false). Leasing FlowSpec alone
does not change this. If prefixd stops while the speaker runs, they stay
announced until prefixd returns or an operator withdraws them. `lease` is
present with `blackhole.leased` or `bgp.rustbgpd.leased_flowspec`: `state` is
`none` (no generation held yet), `live`, `renewal_failing` (the last renewal
failed but positive lease time remains), `estimate_lapsed` (the local estimate
passed and speaker confirmation is pending), `expired` (a complete owner read
confirmed the held generation is no longer live), `unknown` (confirmation
failed, timed out, was malformed or stale, the read is unsupported, or a
positive sample was consumed in transit), `not_renewing` (dry-run, which never
renews) or `standby` (this controller is standby and stopped renewing at its
TTL bound; another controller may still keep the lease live).

A bounded, single-flight owner read observes the speaker off the request path
at the earlier of a full lease since confirmed live proof or the sampled
remote deadline, and retries unresolved reads at a bounded cadence. It runs
only for an active controller or a renewing standby; a stopped standby stays
`standby` and performs no owner reads. It never blocks renewal, restart
detection, health, doctor or scrape, and rechecks a positive sample while
stopped or overdue. A matching positive read updates remote evidence only: it
sets the displayed countdown and returns `live` while renewal is healthy, or
`renewal_failing` when renewal failed. The countdown is measured from the
monotonic request start plus the reported remaining milliseconds, conservatively
allowing for wire rounding, and positive display seconds are rounded up. It
does not refresh local live proof, `renew_until`, renewal attempt history or
`renewal_overdue`; a positive sample consumed in transit reports `unknown`
with null remainder until another read resolves it, never expiry. A renewal
can shorten a deadline and replaces the old sample; a
leased add guarantees at least its requested duration, not an exact deadline.
A rounded zero is never proof. For an already held pair, a complete read with
matching zero, complete absence or a different pair confirms only the old
generation is dead; it never adopts a replacement. At initial recovery absence
means `none`. A restart or definitive renewal refusal keeps immediate
invalidation and fenced full re-add, retaining the lost pair separately for
confirmation before displaying `expired`; it does not wait for a read to
repair. A diagnostic read alone triggers no writes, clears no retry ownership
and does not bypass the TTL bound. Results overtaken by a same-generation add
or renewal, restart, role change or newer sample are discarded, and stale
evidence is invalidated on handoff. Dry-run `not_renewing`, stopped `standby`,
disabled and GoBGP behavior are unchanged.

During a PostgreSQL outage the active controller loses its fence within
seconds, so it reports `standby` with `renewal_stopped: "ttl_bound"`, not
`expired` or `estimate_lapsed`, even after rustbgpd has removed the routes;
detect that from `renewal_stopped` together with
`prefixd_controller_fence_active`. `generation` is held in memory and changes
after a speaker restart. `remaining_seconds` is positive and rounded up for
`live` and `renewal_failing`, `0` only for confirmed `expired`, and null for
`estimate_lapsed`, `unknown`, `none`, `not_renewing` and `standby`. At startup
it is seeded from the remaining milliseconds rustbgpd reports for the adopted
generation, measured from the adoption request start; this can be longer or
shorter than the current `lease_seconds`. A renewal attempt can shorten the
estimate to the configured duration because rustbgpd may apply it even if the
reply is lost. Owner reads respect the earliest unresolved attempt's cap,
even across retries. Once that cap passes, a positive read alone reports
`unknown`, not a new deadline. The attempt alone never extends the estimate. A successful
renewal resets it to the configured duration. A leased add can extend the same
generation but cannot shorten it. `last_renewal_at` records attempts,
including failures. RPC delay limits its accuracy. It proves neither route
installation nor router forwarding.
`renewal_overdue` is true only for a held `live` or `renewal_failing` lease when
two renewal intervals have passed since the last live observation, or renewal
stopped at the TTL bound. It is sampled when health is read, independent of
the confirmation read, so a stalled renewal task cannot leave the dashboard
silently showing its old live state. This warning does not prove remote
expiry. It reads `false` for `expired`, `estimate_lapsed` and `unknown`. A
successful renewal or leased add refreshes the observation. The separate
`prefixd_injection_lease_renewal_overdue` scrape gauge is unchanged and stays
independent of confirmation-read success.
`has_leased_intent` describes local desired leased intent, not remote routes:
null before observation, true after a committed owned leased write or a
successful inventory containing owned leased intent, and false after a
successful empty inventory with no intervening leased write. A failed read
keeps the previous value; a leased write overlapping an older empty read keeps
true. Only explicit false suppresses lease-specific health degradation and
banner warnings, so a historical expired generation does not alarm forever on
an idle controller. Unknown intent does not suppress a lease warning.
`last_renewal_result` is `success`, `not_live` or `error`. `renew_until` is the
latest `expires_at` among the leased routes this owner holds. A leased enforced
controller sets it at startup from the POP's active leased rows before its
first renewal; otherwise it is null before the first read or leased write. The
read at the start of each reconciliation pass (on a timer in standby) sets it,
and every leased admission or TTL extension raises it. An empty leased set
sets it to the read itself. An already-past startup expiry or empty startup
seed stops renewal at once. Renewal is unfenced but runtime reads stop one
margin after `renew_until`, the larger of
`blackhole.lease_seconds` and `timers.reconciliation_interval_seconds` plus a
third of the lease: the last renewal is sent only if its deadline ends by then.
A database outage therefore cannot renew leased routes past the owner's latest
leased TTL; `renewal_stopped` is then `ttl_bound`, which is a
bound, not a failed renewal. The bound is owner-wide, so a leased route can
outlive its own TTL while a later leased TTL keeps the lease live.
`renewal_stopped` is omitted while renewal continues, while no generation is
held and in dry-run. Health performs no rule inventory probe.

`blackhole_exports` is present when `blackhole_export` is true (rustbgpd). It
summarizes the last reconciliation pass's
[export evidence](speaker-backends.md#export-evidence) for active enforced
blackholes: `blackholes`, peer `counts` by disposition, `errors` (reads that
failed, so export is unknown), `no_local_route`, `observed_at` and `unexported`.
A committed disposition records the peer's Adj-RIB-Out, not router receipt or
enforcement.

`flowspec_exports` is present when `flowspec_export` is true (rustbgpd). It uses
the same fields, with `rules` instead of `blackholes`, for exact-key export of
active FlowSpec rules, excluding those recorded as dry-run or already expired.
An untagged legacy admission mode remains unknown.

For both kinds, summary `observed_at` is the time of the last pass with at
least one successful export read, including `no_local_route`. It starts at
`null` and keeps the ownership tenure it was read in. While there are rules, it
stays historical across ownership loss until a read succeeds in the new tenure.
Neither an empty
candidate set nor a pass where every read failed advances it. A known candidate
set drops rules that have ended. If the set cannot be read, the controller
keeps the last known set and counts every retained rule as an error, or one
inventory error when there are no known keys.

Each `unexported` entry gives `mitigation_id`, `prefix`, a bounded `reason`,
a `message` and the `observed_at` of the read that found no committed peer.
Check `retained` on **each entry**: `false` means the rule was read in the
current ownership tenure with no active inventory failure and no change to its
listed Established peers; `true` means the warning is from an earlier read
because the rule's own read failed, its tenure ended, the candidate inventory
failed in this tenure, or a listed peer changed state or restarted.
`*_export_unexported` depends only on fresh (`retained: false`) warnings, and
`flowspec_export_no_local_route` counts only fresh missing local routes, even
when another rule or an earlier `observed_at` makes the summary `historical:
true`. A partial pass can report fresh warnings alongside `*_export_error` or
`*_export_historical`. If every read failed or is retained, only the error or
historical reason applies. Each condition degrades health.

`historical` is true if `observed_at` or any retained route predates the
controller's last loss of ownership, or if any rule's listed Established peer
changed after it was read. It is false when there is no rule to read. The top-level status remains `standby` while
ownership is absent; after ownership returns, historical evidence makes it
`degraded` until a fresh complete observation replaces each retained route and
updates `observed_at`. Historical counts and warnings describe the retained
observation, not current export.

Export freshness is judged against the same fresh peer read when it succeeds.
Evidence is stale when a peer listed as Established in the retained evidence is
now missing, disabled, not Established or held down by a latch or unknown admin
state, or its current session is younger than the evidence: the backend's
current session age (rustbgpd `uptime_seconds`, GoBGP `TimersState.uptime`) is
compared with the age of the evidence's `observed_at`, with an allowance toward
continuity of two seconds plus the peer read time, to absorb rounding, small
clock differences and the read's latency. A clearly younger session is stale; a
restart within the allowance can remain hidden until the next pass. When the
backend reports no session age, only current state is used, so a short flap
between two passes is not visible. Stale evidence uses the existing historical
export treatment and `blackhole_export_historical` or
`flowspec_export_historical`; after a short flap, health may stay `degraded`
until the next complete reconciliation pass replaces the evidence. Health never
performs an export RPC.

Peer identifiers in `bgp_sessions` preserve IPv6 link-local scope, for example
`fe80::1%eth0`. Interface-only neighbors use a stable `interface:eth0` key.
Blackhole export peer addresses use the learned scoped endpoint, and unbound
neighbors remain non-Established. These strings distinguish neighbors on
different links; they are not all bare IP literals. See
[scoped neighbors](speaker-backends.md#scoped-and-interface-only-neighbors).

When `scrubber.enabled` is true but the profile read times out, the response
sets `speaker.scrubbers_unavailable: true` and omits `speaker.scrubbers`.
Both fields are absent when disabled. A successful `speaker.scrubbers` maps
each configured profile ID to its `armed` and `ready` flags, `readiness`
(`ready`, `not_ready` or `unknown`), the monitor's `observed_at` and any
`latch_reason`. It carries no target, victim or monitor credential; see
[manual scrubber diversion](#manual-scrubber-diversion).

Top-level `version` and `uptime_seconds` describe prefixd. `speaker.daemon`
independently reports authenticated speaker process metadata: `observed`, `error`
or `unsupported`. Successful observations carry receipt time `observed_at`,
reported uptime (including zero), readiness and a nullable daemon version. Empty
versions remain unknown. Errors and unsupported observations carry null metadata.
GoBGP's current API lacks this process metadata; peer uptime is not substituted.
The additional health probe runs concurrently with existing checks, with a
two-second observation budget including retries. This may add latency. No rule
inventory or routing-enforcement probe is performed.

The compatibility field `gobgp.status` describes the selected speaker's peer
observation: `connected` means a successful read, including zero peers; `error`
includes an error string; `unsupported` omits `error` and leaves `bgp_sessions`
empty. The peer read has a 3-second deadline; a speaker that does not answer in
time reports `error`, which makes the overall status `degraded`. Unsupported optional observation alone allows `healthy`. An empty peer
map must be interpreted together with that status. The public liveness response
is unchanged. None of these fields proves announcement or router enforcement.

> **Migration note (v0.8.2 → v0.8.3):** The public `GET /v1/health` endpoint no longer returns BGP sessions, database status, or operational details. Monitoring systems and scripts that parse these fields must switch to `GET /v1/health/detail` with authentication. See [ADR 015](../adr/015-health-endpoint-split.md).

### Peer Sessions (Authenticated)

```http
GET /v1/health/peers
Authorization: Bearer <token>
```

A narrow read-only projection of per-peer BGP session state for the routers
in **Settings → System**. Any operator role (Viewer and up) may read it. In `credentials`
mode, missing credentials return `401`, ingest tokens return `403`, and a token bound to another POP
returns `403`. It performs one bounded peer observation with the same
three-second speaker deadline as health detail.

`status` is one of:

| Status | Meaning |
|---|---|
| `observed` | The speaker returned at least one peer; `peers` lists them. |
| `no_peers` | The speaker read succeeded with an empty roster; `peers` is `[]`. |
| `unsupported` | The selected speaker has no peer observer; `peers` is absent. |
| `error` | The peer read failed or timed out; `peers` and speaker error text are absent. |

`observed_at` is the controller time when the read started. `peers` rows are
sorted by peer name and contain `peer`, `address`, raw BGP `state`, the
speaker-reported `admin_state`, and `session_age_seconds` for an established
session when reported. This endpoint omits free-text peer descriptions. A stale
controller receipt is determined by the client from local receipt age, not a
server timestamp, and must not present peers as established. Peer session state
is not evidence that mitigations are installed or enforced.

```json
{
  "status": "observed",
  "observed_at": "2026-10-18T12:00:00Z",
  "peers": [
    {
      "peer": "192.0.2.1",
      "address": "192.0.2.1",
      "state": "established",
      "admin_state": "enabled",
      "session_age_seconds": 43200
    }
  ]
}
```

### Stats

```http
GET /v1/stats
```

**Response:**

```json
{
  "total_active": 12,
  "total_mitigations": 1543,
  "total_events": 9821,
  "pops": [
    { "pop": "iad1", "active": 8, "total": 900 },
    { "pop": "fra1", "active": 4, "total": 643 }
  ]
}
```

### Stats Timeseries

```http
GET /v1/stats/timeseries?metric=mitigations&range=24h&bucket=1h
Authorization: Bearer <token>
```

Returns gap-filled time buckets for charting. Supported metrics: `mitigations`, `events`. Range up to 7d, bucket minimum 5m.

Range accepts bare hours, `h` or `d`; bucket accepts bare minutes, `m` or `h`.
Outer whitespace is ignored. Invalid formats and quantities outside unsigned
32-bit range use the defaults (24 hours and 60 minutes). Unit conversions saturate
at the unsigned 32-bit maximum before the 168-hour range cap and 5-minute bucket
minimum are applied.

**Response:**

```json
{
  "metric": "mitigations",
  "buckets": [
    { "bucket": "2026-02-20T00:00:00Z", "count": 0 },
    { "bucket": "2026-02-20T01:00:00Z", "count": 3 },
    { "bucket": "2026-02-20T02:00:00Z", "count": 1 }
  ]
}
```

### IP History

```http
GET /v1/ip/192.0.2.1/history?limit=100
Authorization: Bearer <token>
```

Returns events and mitigations for a given IP, plus customer/service context from
inventory. Customer context comes from a listed asset or a customer prefix;
service context comes only from a listed asset. Rows are matched by address, so
events and mitigations stored under any spelling of it, including history from
before victims were canonical, are included; the response's `ip` is the
canonical form. Incident reports
(`GET /v1/reports/incident`) match the same way. Each type is limited to the newest `limit` rows (default 100, maximum
1000). An undecodable mitigation within that selection returns `500`; the response
does not silently omit it. Rows for other IPs or outside the selected limit do not
affect this history request. Embedded mitigation objects do not include
`withdrawal_pending`; read the mitigation list or detail for that state.

**Response:**

```json
{
  "ip": "192.0.2.1",
  "customer": { "customer_id": "acme", "name": "ACME Corp" },
  "service": { "service_id": "web", "name": "Web Frontend" },
  "events": [
    {
      "event_id": "...", "source": "fastnetmon", "event_timestamp": "...",
      "ingested_at": "...", "vector": "udp_flood", "bps": 5000000000,
      "pps": 1200000, "confidence": 0.95,
      "port_coverage": { "omitted": [], "refused": [443], "unknown": [] }
    }
  ],
  "mitigations": [
    { "mitigation_id": "...", "status": "active", "action_type": "police", "vector": "udp_flood", "created_at": "...", "expires_at": "..." }
  ]
}
```

### Config Settings

```http
GET /v1/config/settings
Authorization: Bearer <token>
```

Returns the running daemon configuration with sensitive fields redacted (allowlist approach). See [ADR 014](../adr/014-allowlist-config-redaction.md).

**Response:**

```json
{
  "settings": {
    "pop": "iad1",
    "mode": "enforced",
    "http": { "listen": "0.0.0.0:8080", "auth": { "mode": "credentials" }, "rate_limit": { "events_per_second": 100, "burst": 500 } },
    "bgp": { "mode": "sidecar", "local_asn": 65010, "default_scope": "global", "vpn_scopes": { "TRANSIT": { "family": "ipv4", "rd": "64500:40", "route_targets": ["64500:777"], "allow_source_only": false } }, "neighbors": [{ "name": "172.30.30.3", "address": "172.30.30.3", "peer_asn": 65001, "afi_safi": ["ipv4-flowspec"] }] },
    "guardrails": { "require_ttl": true, "dst_prefix_minlen": 32, "dst_prefix_maxlen": 32, "max_ports": 5 },
    "blackhole": { "enabled": true, "leased": true, "max_ttl_seconds": 3600, "upstreams": [{ "name": "transit-a", "tested_ipv4": "2026-12-20", "tested_ipv6": null }] },
    "quotas": { "max_active_per_customer": 20, "max_active_global": 500 },
    "timers": { "default_ttl_seconds": 120, "min_ttl_seconds": 30, "max_ttl_seconds": 1800, "reconciliation_interval_seconds": 30 },
    "storage": { "connection_string": "[redacted]" },
    "observability": { "log_format": "json", "log_level": "info" },
    "safelist": { "count": 3 },
    "shutdown": { "drain_timeout_seconds": 30 }
  },
  "loaded_at": "2026-02-18T12:00:00Z"
}
```

> **Note:** TLS paths, bearer token env vars, BGP passwords, gRPC endpoints, router ID, and safelist prefixes are omitted. `bgp.default_scope` and `bgp.vpn_scopes` are included for authenticated readers; RD, route-target and infrastructure-prefix selectors are routing configuration, not credentials. `blackhole` lists the names and test dates of the [transit providers](configuration.md#transit-providers); their markers, networks and edge routers, and the blackhole communities and next hops, are omitted.

### Config Inventory

```http
GET /v1/config/inventory
Authorization: Bearer <token>
```

Returns customer/service/IP asset data from `inventory.yaml`. Inventory is
read-only through the API; there is no `PUT /v1/config/inventory`. Edit
`inventory.yaml` and use `POST /v1/config/reload`, or restart.

**Response:**

```json
{
  "customers": [
    {
      "customer_id": "cust_example",
      "name": "Example Customer",
      "prefixes": ["203.0.113.0/24"],
      "services": [
        {
          "service_id": "svc_dns",
          "name": "DNS Service",
          "assets": [{ "ip": "203.0.113.10", "role": "dns" }],
          "allowed_ports": { "udp": [53], "tcp": [53] }
        }
      ]
    }
  ],
  "total_customers": 1,
  "total_services": 1,
  "total_assets": 1,
  "loaded_at": "2026-02-18T12:00:00Z"
}
```

### Configuration revisions

The playbook, alerting and correlation editors use an opaque `revision` to
refuse a stale save. `GET` on each of those three endpoints includes a
top-level `revision` string, and `PUT` must send the same value back, either
as a top-level field of the request body (playbooks and alerting) or as the
`"revision"` field beside `"config"` (correlation). The revision field is
required in all three request schemas in the OpenAPI document.

A revision is an HMAC-SHA256 over the section name, the source kind (inline
`prefixd.yaml` or standalone file) and the exact YAML bytes that produced the
running copy, each length-prefixed and keyed with a random process-local key
created at startup. It is not a plain hash of the file and the key is never
logged. The value is opaque; it changes on a successful write or reload of
changed bytes, while a save that writes identical bytes keeps the same
revision. Every revision changes when the controller restarts, so an open
editor or script must fetch the current `revision` again after a restart.
Formatting-only hand edits change the bytes and therefore conflict too. The
same bytes in inline `prefixd.yaml` and a standalone file have different
revisions because the source kind is part of the input; inline alerting and
correlation never share a revision because the section name is too.

Each `PUT` decodes the body shape before taking the section write lock.
Under the lock it checks the running revision and the current source file
bytes on disk (including the existence of a conflicting standalone target when
the running section is inline). For alerting, it merges `***` sentinels with
the running secrets before validating the candidate; playbooks and correlation
validate after the revision check. It then saves, publishes and audits. A
missing or empty revision returns `400 validation_failed` with
`details.errors: ["revision is required"]`.

A revision, running-copy or disk mismatch returns `409 conflict_config_revision`
with `details.reason` and a fixed `error` message. Writes, publication and
audit entries do not happen. The refusal never carries the current revision,
file content or a secret. Scripts must stop and follow the reason instead of
retrying the same revision:

| `details.reason` | Fixed `error` message | Recovery |
|---|---|---|
| `version_changed` | `the running configuration is newer; fetch it and review your changes` | Fetch the latest `GET` and review the changes before sending its revision |
| `file_changed` | `the configuration file on disk changed; reload the configuration, then fetch it` | `POST /v1/config/reload`, then fetch the loaded copy and send its revision |
| `restart_required` | `the alerting configuration in prefixd.yaml differs from the running copy; restart the controller, or put the alerting you want in alerting.yaml and reload` | Restart the controller, or put the alerting you want in `alerting.yaml` and reload |

A valid hand edit can be adopted with `POST /v1/config/reload`; an invalid one
must be fixed first. Without `alerting.yaml`, reload compares inline alerting
with the running copy using the same comparison as `restart_required`: equal
alerting adopts the `prefixd.yaml` revision and source, while different
alerting reports the `alerting` keys in `restart_required` and leaves saves
returning `409 restart_required` rather than reading a stale or missing file.
Deleting `alerting.yaml` and reloading follows the same rule.

A serialized configuration larger than 4 MiB is refused with
`400 validation_failed` before any backup or temporary file is written. A disk
read failure during the check (missing, unreadable, not a regular file, or
larger than 4 MiB) is `500 internal_error` with a fixed message and writes
nothing; it is never treated as "unchanged". A missing source file returns a
message telling the operator to restore the file or reload the configuration.
Saves, reload, startup and `--check` refuse a FIFO or device as not a regular
file instead of waiting on it. Reload and startup set no size limit.

Just before it writes or publishes, each `PUT` and reload checks again that
this controller still holds the [controller fence](../how-to/upgrading.md#controller-fence-and-rolling-deploys)
it held when the request arrived. If it lost the fence while waiting, the
request gets `503 standby`, or `503 fence_lost` if it has taken the fence back,
and nothing is written or published. Losing the fence during the write itself
is not detected.

API `PUT`s and reload are serialized by the section locks. External editors do
not take those locks, so a hand edit that lands exactly between the revision
check and the atomic rename can still be overwritten. Use the API or an editor
that respects the revision to avoid that window. Alerting revisions cover the
stored file bytes, including inline secrets, never the redacted JSON response;
`***` sent in a `PUT` is merged after the revision matches and before
validation, and the new revision describes the merged file.

Saves write a temporary file at `0600`, preserve an existing file's mode
before the atomic rename, leave a new file at `0600`, and replace a `.yaml.bak`
copy through a private temporary file whose mode is never wider than the file.
The temporary file is removed on failure. A save makes the controller's user
the file owner and its primary group the group owner unless the directory is
setgid. Configuration text that can reach PostgreSQL or a mitigation reason
refuses NUL on startup, reload, `prefixd --check`, saves and event preview
drafts, with `400 validation_failed` and `details.errors` naming the position
or field and never the value; see
[configuration validation](configuration.md#validation). See
[keeping configuration file access](../how-to/upgrading.md#keep-configuration-file-access-after-upgrading).

### Config Playbooks

```http
GET /v1/config/playbooks
Authorization: Bearer <token>
```

Returns playbook definitions from `playbooks.yaml`. Every playbook names its
`mode`, `enforce` or `observe`, even when the file leaves it out.

**Response:**

```json
{
  "playbooks": [
    {
      "name": "udp_flood_police_first",
      "mode": "enforce",
      "match": { "vector": "udp_flood", "require_top_ports": false },
      "steps": [
        { "action": "police", "rate_bps": 5000000, "ttl_seconds": 120 }
      ]
    }
  ],
  "total_playbooks": 1,
  "loaded_at": "2026-02-18T12:00:00Z",
  "revision": "1c4971a94cdec80a1e007e31dc8539a8c322bbe2c51d9a12ea16cddce05ca4c2"
}
```

### Update Playbooks

```http
PUT /v1/config/playbooks
Authorization: Bearer <token>
Content-Type: application/json

{
  "revision": "1c4971a94cdec80a1e007e31dc8539a8c322bbe2c51d9a12ea16cddce05ca4c2",
  "playbooks": [
    {
      "name": "udp_flood_police_first",
      "match": { "vector": "udp_flood", "require_top_ports": false },
      "steps": [
        { "action": "police", "rate_bps": 5000000, "ttl_seconds": 120 }
      ]
    }
  ]
}
```

**Admin only.** Requires the current `revision` (see
[configuration revisions](#configuration-revisions)). Checks it, validates,
writes to `playbooks.yaml` (with `.bak` backup), and hot-reloads. Returns the
updated playbooks response, including the new `revision`, on success. A
conflict returns `409 conflict_config_revision` with `details.reason`; a
serialized result over 4 MiB returns `400 validation_failed`.

**Switching a playbook to observe.** When the save moves an enforced playbook to
[observe](configuration.md#observe-a-playbook-before-enforcing-it), the answer
adds `observe_switches`, one entry per playbook:

```json
{
  "playbook": "udp_flood_large",
  "may_take_over": [{ "playbook": "udp_flood_default", "action": "discard" }],
  "may_match_nothing": false,
  "needs_confirmation": true,
  "live_rules": [
    {
      "mitigation_id": "550e8400-e29b-41d4-a716-446655440000",
      "victim_ip": "203.0.113.10",
      "action_type": "police",
      "rate_bps": 5000000,
      "expires_at": "2026-12-22T12:02:00Z"
    }
  ],
  "live_rule_count": 1,
  "unattributed_rule_count": 0
}
```

- `may_take_over` names the enforced playbooks that may answer its events, with
  the strongest action of each one's first step. `may_match_nothing` says that
  some or all events may match no enforced playbook. Both come from the
  matchers alone, so they say what may happen, not what will.
- `live_rules` lists active rules at this POP that were created under the
  playbook's current name, latest expiry first, at most 100. `live_rule_count`
  counts them all. The switch leaves them in place. Dry-run rules are left out.
  `unattributed_rule_count` counts active rules that may belong to any playbook:
  the stored decision can't be read, or the rule is older than stored decisions
  and isn't known to be manual. All three are null when the rules could not be read within a second.
  The list is a snapshot: rules created under an older name, or by a ban in
  progress, may be missing.
- If a discard or blackhole playbook may take over, the save returns `409
  takeover_unconfirmed` with the same list in `details.observe_switches` and
  writes nothing. To save, send every such takeover in `confirm_takeover`,
  exactly as reported:
  `[{"playbook": "udp_flood_large", "takes_over": "udp_flood_default", "action": "discard"}]`.
- Playbook saves, checks and reload check both the running limits and the
  limits in `prefixd.yaml` for the next start, using the configured backend's
  capabilities for the next start and the running speaker's when those are
  stricter for the same backend. A refusal names which set failed (`running
  limit` or `after the next restart (prefixd.yaml)`). An issue the running
  limits already report is not repeated for the next start. A next-start
  refusal is a warning instead when the running playbooks already have the
  same issue under those limits, so a repair one playbook at a time or an
  unrelated edit is not blocked while the file has lower limits; a save that
  adds a new issue is refused. A FlowSpec TTL conflict is refused against the
  running limits; the next-start check warns about it, as startup does. Saves
  and checks return `warnings` for limit issues that only warn under the
  running or next-start limits, and when `prefixd.yaml` cannot be read or
  parsed for that check, without quoting the file; the save still succeeds.
  They also hold one warning per enforced `vector: unknown` playbook that
  [drops all traffic to an address](configuration.md#playbooks-that-can-never-be-selected).
  A draft preview refuses the same errors but returns no warnings.
- With `"check_only": true`, the request runs the same checks and returns
  `observe_switches`, but saves and audits nothing. `playbooks`, `revision`
  and `loaded_at` are then the running ones. It needs the same Admin role as a save.

**A switch to observe is its own save.** A save can move one enforced playbook to
observe. A save that does so, or that adds, renames or edits an observing one,
must keep every enforced playbook with the same name, policy and order, and
can't add another. Otherwise it returns `400 validation_failed`. Moving a
playbook from observe to enforce has no such limit. To swap a tuned copy in,
[enforce it and remove the original in one save](configuration.md#observe-a-playbook-before-enforcing-it).

A switch in either direction is audited as `change_playbook_mode`.

While any playbook observes, a save must send `mode` for every playbook.
Without it the save returns `400 validation_failed`, so a client that doesn't
know the field can't start enforcing a playbook by accident.

**Validation rules:**
- `mode` is `enforce` or `observe`; at most eight playbooks can observe
- Unique playbook names (max 128 UTF-8 bytes)
- Valid vector (`udp_flood`, `udp_amplification`, `syn_flood`, `ack_flood`, `icmp_flood`, `unknown`)
- At least one step per playbook
- Each step has one `action` (`police`, `discard` or `blackhole`) or a `rules`
  list, never both. `rules` steps are valid only in `udp_amplification`
  playbooks ([multi-rule steps](configuration.md#multi-rule-steps-udp-amplification));
  [blackhole steps](configuration.md#blackhole-steps) are not
- A static `src_ports` list in a `rules` step must have at most
  `guardrails.max_ports` distinct ports; a longer list is refused at startup,
  reload and this edit, not per event
- `police` steps require `rate_bps > 0` exactly representable as an `f32` bytes/second traffic rate
- `discard` steps must omit `rate_bps` or set it to `null`
- `ttl_seconds` must be 1-86400
- `require_confidence_at_least` must be 0.0-1.0
- First step must not have escalation requirements
- `match.source`, `match.customer_id` and `match.service_id` must not be empty,
  and no `match` field may be `null`; omit a field to leave it unset
- `match.min_pps` and `match.min_bps` must be at most 9007199254740991, the
  largest safe integer in JavaScript
- No playbook may be covered by an earlier enforced one
  ([match criteria](configuration.md#playbooks-that-can-never-be-selected))

Startup, reload and `prefixd --check` apply the same rules. `GET` omits unset
matchers. A client that edits playbooks must send back every field it received,
because a dropped matcher widens the playbook.

A playbook may carry more than one step. These rules accept that shape, but the
controller executes only the first step. After a successful update it logs the
same warnings as startup and reload: for a playbook with more than one step, a
`scope: prefix` playbook that is unreachable under the current guardrails, a
`discard` or `blackhole` playbook without any constraint or for
`vector: unknown`, and a customer or service missing from the running inventory.
Warnings do not change the status; see
[step selection](configuration.md#step-selection).

**Error response (400):**

```json
{
  "code": "validation_failed",
  "error": "validation failed",
  "details": { "errors": ["playbook[0] (\"bad\") step[0]: action 'police' requires rate_bps > 0"] }
}
```

A body that does not decode, such as an unknown key at any level of a
playbook, also returns `400` with one sanitized entry in `details.errors`:
the JSON path and `unknown field`, `missing field` or `duplicate field` with
the key, such as ``playbooks[0]: unknown field `detector` ``, or
`<path>: invalid type or value`. Submitted values are never echoed. The
dashboard's playbook editors show these entries verbatim.

### Alerting Config

```http
GET /v1/config/alerting
Authorization: Bearer <token>
```

Returns configured alert destinations with secrets redacted.

**Response:**

```json
{
  "destinations": [
    {
      "saved_index": 0,
      "type": "slack",
      "webhook_url": "***",
      "channel": "#ddos-alerts"
    },
    {
      "saved_index": 1,
      "type": "pagerduty",
      "routing_key": "***",
      "routing_key_env": "PAGERDUTY_ROUTING_KEY",
      "events_url": "https://events.pagerduty.com/v2/enqueue",
      "events": ["mitigation.created"],
      "operations": true
    }
  ],
  "events": ["mitigation.created", "mitigation.expired"],
  "revision": "7504ac5e97f7fe049021b9b78ba68918337137446ece221098631c1635783146"
}
```

Each destination carries `saved_index`, its 0-based position in the saved list
at that `revision` (the same position `POST /v1/config/alerting/test` reports
in `index`). `saved_index` is an API-only field: it is never written to
`alerting.yaml` and is refused if present in `alerting.yaml` or inline
`alerting` in `prefixd.yaml`. A secret read from the environment keeps its `***`
value and adds the variable name in its `*_env` key, such as `routing_key_env`.
Variable names are not secret; their values are never returned. See
[alert destination secrets](configuration.md#alert-destination-secrets).

**Per-destination events:** A nonempty `events` array overrides the global filter. An absent or empty array inherits the global `events` list. An absent or empty global list allows all events. Startup, reload and `PUT /v1/config/alerting` reject `mitigation.escalated` in either list. The `test` alert ignores every filter and reaches each destination; `test` is not a filter value. Alert deliveries follow no redirects; a 3xx response fails the delivery. Set each destination to its final URL. See ADR 017.

**Operational incidents:** `operations` is a per-destination boolean, default `false`, returned only when `true`. A destination with `operations: true` receives `operations.degraded` and `operations.recovered`; filters never select them. Startup, reload and `PUT /v1/config/alerting` reject either name in the global or a destination's `events` list with `400` and `validation_failed` and `details.errors`, each error naming the key path and telling the operator to set `operations: true` instead. The editor's `PUT` keeps the flag as sent. See [operational incidents](../how-to/alerting.md#send-operational-incidents).

### Update Alerting Config

```http
PUT /v1/config/alerting
Authorization: Bearer <token>
Content-Type: application/json

{
  "revision": "7504ac5e97f7fe049021b9b78ba68918337137446ece221098631c1635783146",
  "destinations": [
    {
      "type": "slack",
      "webhook_url": "https://hooks.slack.com/services/T.../B.../xxx",
      "channel": "#ddos-alerts"
    }
  ],
  "events": ["mitigation.created", "mitigation.withdrawn"]
}
```

**Admin only.** Requires the current `revision` (see
[configuration revisions](#configuration-revisions)). Checks it, merges
redacted secrets (`***`) with existing values, then validates, writes to
`alerting.yaml` (with `.bak` backup), and hot-reloads the alerting service.
Returns the updated config with secrets redacted and the new `revision`. A
conflict returns `409 conflict_config_revision` with `details.reason`; a
serialized result over 4 MiB returns `400 validation_failed`. The revision
covers the file bytes including real secrets, so a GET response's redacted JSON
is not hashed; never derive a revision from it.

**Secret merge:** If a secret field (e.g. `webhook_url`, `bot_token`, `routing_key`, `api_key`, `url`, `secret`) or a generic header value equals `"***"`, the server carries forward the real secret solely from `saved_index`, the destination's 0-based position in the saved list pinned by `revision`. Nothing is guessed by channel, region, URL or uniqueness. A client that reads `GET /v1/config/alerting`, edits the returned objects and sends them back in `PUT` keeps working because `GET` populates `saved_index` on every entry. New destinations omit `saved_index` and must provide literal secrets.

- Each `saved_index` must be in range, have the same destination `type`, and be used at most once across the request. Omitting `saved_index` on a `"***"` secret, passing an out-of-range or mismatched index, or reusing one `saved_index` twice returns `400` naming the destination (`destination[i] (<type>)`) and telling the operator to enter the secret again.
- A saved secret is never redirected to a new target: changing `chat_id` (Telegram), `events_url` (PagerDuty), `region` (OpsGenie) or `url` (Generic) while keeping a `"***"` secret or header returns `400` naming that destination. Only Slack's legacy `channel` field may change with a kept secret.
- A destination may keep an existing `*_env` key (with `"***"` beside it) only when its `saved_index` points to the same unused saved destination and its type, variable name and `events_url`, `url`, `chat_id` or `region` are unchanged. A new, duplicated, repositioned-without-`saved_index` or retargeted `*_env` key returns `400` before any variable is read; set `*_env` keys in `alerting.yaml` on the controller host. Setting both a literal secret and its `*_env` key is rejected. Inherited `"***"` secrets come only from destinations with inline secrets.
- `saved_index` is never written to `alerting.yaml` and is refused by startup, `prefixd --check` and reload if placed in a configuration file.

**Validation rules:**
- Slack/Discord/Teams: `webhook_url` required, max 1024 UTF-8 bytes, must be valid `https://` URL
- Telegram: `bot_token` and `chat_id` required, `chat_id` max 64 UTF-8 bytes
- PagerDuty: `routing_key` required, `events_url` max 1024 UTF-8 bytes, must be valid `https://` URL
- OpsGenie: `api_key` required, `region` must be `us` or `eu`
- Generic: `url` required, max 1024 UTF-8 bytes, must be valid `https://` URL
- URL host protections: `localhost`, `.localhost`, and literal private/local IPs (including `169.254.169.254`) are rejected
- A `*_env` key must name a set, nonempty variable; URL checks apply to its value
- A string value written entirely as `${...}` is rejected, naming its key; prefixd does not expand placeholders
- For `mitigation.escalated`, the error identifies the filter path. List the events to keep or remove the destination. Clearing the list can widen delivery.

**Error response (400):**

```json
{
  "code": "validation_failed",
  "error": "validation failed",
  "details": { "errors": ["destination[0] (slack): webhook_url is required"] }
}
```

### Test Alerting

```http
POST /v1/config/alerting/test
Authorization: Bearer <token>
```

Sends a test `test` event, titled `Test Alert`, to every configured destination
whatever its event filter, and returns one result per destination. Each result's
`index` is the destination's position in the running configuration, counted
from 0; clients key results by it rather than by array position. Requires admin
role. PagerDuty and Opsgenie incidents the test opens are resolved or closed
using a unique `prefixd-test-<UUID>` ID. Opsgenie confirms asynchronous
creation before cleanup and confirms closure; failed cleanup is a test error.
HTTP error bodies are omitted; errors contain only the destination and status.
A 3xx response is a failed delivery because prefixd follows no redirects; its
error is `<type> answered with a redirect (HTTP <status>); configure the final
URL for this destination`. Redirect errors contain neither the configured URL
nor the `Location` header. See
[send a test alert](../how-to/alerting.md#send-a-test-alert).

**Response:**

```json
{
  "results": [
    {"index": 0, "destination": "slack", "status": "ok", "error": null},
    {"index": 1, "destination": "pagerduty", "status": "error", "error": "pagerduty returned HTTP 403 (response body omitted)"}
  ]
}
```

### Correlation Config

```http
GET /v1/config/correlation
Authorization: Bearer <token>
```

Returns the correlation engine configuration with secrets redacted. See the [Correlation](configuration.md#correlation) section for field semantics.

**Response:**

```json
{
  "config": {
    "enabled": true,
    "window_seconds": 300,
    "min_sources": 1,
    "confidence_threshold": 0.5,
    "default_weight": 1.0,
    "confidence_decay_half_life_seconds": 0,
    "sources": {
      "fastnetmon": {
        "weight": 1.0,
        "type": "detector",
        "confidence_mapping": {},
        "mode": "primary",
        "match_dimensions": []
      }
    },
    "webhook_adapters": [
      {
        "name": "radware",
        "description": "Radware DefensePro",
        "enabled": true,
        "auth": {
          "type": "hmac",
          "secret_env": "PREFIXD_WEBHOOK_RADWARE_SECRET",
          "header": "X-Signature-SHA256",
          "algorithm": "sha256"
        },
        "root_path": null,
        "fields": {
          "victim_ip": "$.target.ip",
          "vector": "$.alert_type"
        },
        "vector_map": {},
        "default_vector": "unknown",
        "confidence_scale": null,
        "source_id_prefix": null,
        "transforms": {}
      }
    ]
  },
  "loaded_at": "2026-02-22T21:00:00Z",
  "revision": "e31c73fe7f6c7cec330b303b5c810cd0a0f62059a16d93b43f3bce1ed5dd3d81"
}
```

`secret_env` names the environment variable that holds an HMAC adapter's
secret; the secret itself is never returned. The name is returned to every
signed-in role, so an edited `GET` body can be sent back in the `PUT`. It must
be `PREFIXD_WEBHOOK_` followed by one or more of `A-Z`, `0-9` or `_`, for a
disabled adapter too. Anything else is refused by adapter name at startup, on
reload and in a `PUT`, and is never repeated, in case a secret was put there by
mistake.

### Update Correlation Config

```http
PUT /v1/config/correlation
Authorization: Bearer <token>
Content-Type: application/json

{
  "revision": "e31c73fe7f6c7cec330b303b5c810cd0a0f62059a16d93b43f3bce1ed5dd3d81",
  "config": {
    "enabled": true,
    "window_seconds": 300,
    "min_sources": 2,
    "confidence_threshold": 0.7,
    "default_weight": 1.0,
    "sources": {
      "fastnetmon": { "weight": 1.0, "type": "detector", "mode": "primary" }
    }
  }
}
```

**Admin only.** Requires the current `revision` in the wrapper beside `config`
(see [configuration revisions](#configuration-revisions)). Checks it, validates
the config, writes it to `correlation.yaml` (with `.bak` backup), and
hot-reloads the in-memory correlation engine. Returns the updated config with
secrets redacted and the new `revision`. A conflict returns `409
conflict_config_revision` with `details.reason`; a serialized result over
4 MiB returns `400 validation_failed`. So does a malformed body, including an
unwrapped correlation config sent without the `config` field; `details.errors`
names the field, never its value.

Validation rules (rejected with 400 on failure):
- A source with `reports_end: true` must meet the
  [playbook TTL limits for open attacks](../how-to/upgrading.md#check-playbook-ttls-for-open-attacks),
  even with `enabled: false`. Playbook saves and checks apply the same rule.
  A new conflict with next-start limits also fails; correlation saves log
  warnings for existing next-start conflicts.
- `window_seconds` must be > 0
- `min_sources` must be >= 1
- `confidence_threshold` must be between 0.0 and 1.0
- `default_weight` must be >= 0.0
- `confidence_decay_half_life_seconds` must be <= 10 × `window_seconds`
- Per-source `mode=corroborating` requires a non-empty `match_dimensions`; `mode=primary` requires empty `match_dimensions`
- Per-source `reports_end: true` is refused for a corroborating source, `fastnetmon-hostgroup`, and a webhook adapter without `fields.source_id` and `fields.action`
- Webhook adapter `name` must match `^[a-z0-9][a-z0-9-]{0,63}$` and be unique
- Enabled webhook adapters and heartbeat watches must fit `http.auth`,
  `blackhole.detector_sources` and `guardrails.detector_prefix_sources`, both in
  the running controller and in the `prefixd.yaml` on disk, which the next start
  uses. An adapter that conflicts with an edited file blocks every correlation
  save until one of the two is corrected. If the file can't be read, the save
  logs a warning

Turning `reports_end` on first ends the [attacks](#open-attacks) of that source
that are still open from the last time it was on. If that cannot be stored, the
request answers `503` and nothing is saved.

**Response:** Same shape as `GET /v1/config/correlation`, with `loaded_at` set to the update timestamp and `revision` set to the new file's revision.

**Error response (400):**

```json
{
  "code": "validation_failed",
  "error": "validation failed",
  "details": { "errors": ["source 'router-cpu': match_dimensions must be non-empty when mode=corroborating"] }
}
```

### List POPs

```http
GET /v1/pops
Authorization: Bearer <token>
```

**Response:**

```json
[
  {
    "pop": "iad1",
    "active_mitigations": 8,
    "total_mitigations": 1321
  },
  {
    "pop": "fra1",
    "active_mitigations": 4,
    "total_mitigations": 942
  }
]
```

### Confirm protection loss

On `409 protection_loss_unconfirmed`, read `details.impact` before retrying.
It has the shape of `protection` below. `details.reason` is `whole_prefix`,
`empty_inventory`, `coverage_loss`, `customer_loss` (last eligible address)
or `change_no_longer_risky` (a stale retry below every threshold).
`details.stale` reports a mismatched approval independently. Include the opaque
`details.digest` as `confirm_protection_loss` in the JSON request. Never
automate approval. Both routes require Admin on each request.

The digest covers the operation, the exact change (including all reload files
or the safelist prefix and reason), running inventory and stored safelist.
After a change or controller restart a stale digest gets another 409, even
if the change now falls below the threshold. Review the new proposal. An
invalid file still fails validation. If the controller cannot read coverage,
it returns `503 storage_unavailable` without applying the proposal.
An invalid stored prefix is identified in the controller log by `added_at`
and the SHA-256 of the stored prefix text, not the raw value.

### Reload Configuration

```http
POST /v1/config/reload
```

Send an empty body, JSON `null` or an object without `confirm_protection_loss`
for an ordinary reload. Other object fields are ignored. To accept a
[reviewed change](#confirm-protection-loss), send
`{"confirm_protection_loss":"<digest>"}` with `Content-Type: application/json`.

**409 `protection_loss_unconfirmed`:** the inventory would become empty or
[loss reaches 10%](configuration.md#protection-loss) in either family.
Nothing reloads, including unrelated playbook edits. Files on disk stay edited.
To apply the other edits without the loss, restore `inventory.yaml` and reload.

A ban can wait behind the reload's safelist read for up to its five-second
database budget. On timeout the reload fails without publishing; the queued
ban then uses the running configuration. The ban has its own database budget.
Health, configuration reads and alert queueing do not wait for that reload
read lock. Health can report unknown coverage if storage is unavailable.

**Response (200 OK):**

```json
{
  "reloaded": ["inventory", "playbooks", "correlation", "alerting"],
  "restart_required": ["timers.reconciliation_interval_seconds"],
  "protection": {
    "ipv4": {"addresses_added": "256", "addresses_removed": "0", "customers_added": 1, "customers_removed": 0},
    "ipv6": {"addresses_added": "0", "addresses_removed": "0", "customers_added": 0, "customers_removed": 0},
    "customers": [], "omitted": 0
  },
  "observe_switches": [],
  "observe_switches_incomplete": false,
  "timestamp": "2026-02-22T21:00:00Z"
}
```

Address counts are exact decimal strings, including for IPv6. `customers`
samples up to ten customers losing any eligible address, sorted by ID, with
escaped `id` and `name` limited to 80 characters each. `omitted` counts
the rest. The log and `config.reload` audit entry record proposed and applied
counts, outcome and confirmation without names or digest. A failed validation
has unknown proposed counts and zero applied changes. An audit write failure
logs a warning and cannot undo publication.

**Admin only.** Loads and validates every present file before publishing any,
so a failed reload leaves the running configuration unchanged.
`reloaded` lists the sections published. `restart_required` lists dotted
`prefixd.yaml` keys whose file value differs from the running settings but are
read only at startup; it names keys, never values. A key added or removed under
a section, such as a map entry, reports the section's path. Correlation also
falls back to the inline `correlation` section of `prefixd.yaml` when
`correlation.yaml` is absent. Without
`alerting.yaml`, reload compares inline alerting with the running copy: equal
alerting adopts the `prefixd.yaml` revision and source, while different
alerting keeps the running copy and reports the `alerting` keys in
`restart_required`; alerting `PUT`s then return `409 conflict_config_revision`
with `details.reason: "restart_required"`. Add `alerting.yaml` and reload, or
restart the controller, to recover.

`warnings` lists limit issues for the running limits and issues the next start
would only warn about, such as a FlowSpec playbook TTL outside the running or
`prefixd.yaml` limits; a next-start issue whose text the running limits already
report is not repeated, and a next-start refusal that the running playbooks
already have under those limits is reported as a warning. It also holds one
warning per enforced `vector: unknown` playbook that drops all traffic to an
address. It is omitted when empty. A playbook that the next start would refuse
fails the reload with `422` unless that refusal is such an existing issue.

`observe_switches` lists the playbooks this reload moved from enforce to
observe, in the shape described under [Update Playbooks](#update-playbooks). A
mode switch alone needs no reload confirmation. `needs_confirmation` marks a switch that a
`PUT` would have refused without one. `observe_switches_incomplete` is true when
the file moved more than one playbook, or also changed others in a way a `PUT`
refuses. A renamed or edited playbook that now observes, or a playbook that takes
over from two switched ones, may then be missing from the list.

**Response (422 Unprocessable Entity):** a file failed to load or validate.
Reload requires `prefixd.yaml`, `inventory.yaml` and `playbooks.yaml`. Only
`alerting.yaml` and `correlation.yaml` may be absent. A missing directory,
dangling symlink or permission error fails the reload.
The error names the file and includes detail only for
`inventory.yaml` and `playbooks.yaml`; for `prefixd.yaml`, `correlation.yaml`
and `alerting.yaml` it points to the controller log. For a YAML parse error,
that log entry names the key path, line and column but never the value, because
these files hold secrets.

```json
{
  "code": "config_invalid",
  "error": "reload failed: prefixd.yaml is invalid; running configuration unchanged; see controller log"
}
```

An unexpected failure returns 500 with the same shape.

---

## WebSocket

### Real-Time Feed

```
WebSocket: ws://localhost/v1/ws/feed
```

Requires a session cookie unless authentication is disabled (`none`). A client
certificate alone does not authenticate the WebSocket upgrade. Without a session
the upgrade answers `401`; if the session cannot be looked up it answers `503`,
and the client can try again. Each text frame is one JSON object shaped by
`WsMessage` in `/openapi.json`, with `type` selecting the variant.

**Message Types:**

```json
{"type": "mitigation_created", "mitigation": {...}}
{"type": "mitigation_updated", "mitigation": {...}}
{"type": "mitigation_expired", "mitigation_id": "3f2b8a52-1d53-4f0e-8c3a-6f6a3f1f2b10"}
{"type": "mitigation_withdrawn", "mitigation_id": "3f2b8a52-1d53-4f0e-8c3a-6f6a3f1f2b10"}
{"type": "diversion_updated", "diversion": {...}}
{"type": "scrubber_updated", "profile": "scrubber-a", "state": {...}}
{"type": "operations_incident", "incident": {"incident_id": "2c1f6a0e-5d1b-4a8e-9f3c-7b6d5e4c3a21", "pop": "pop-a", "kind": "controller", "status": "open", "causes": ["withdrawal_pending"], "opened_at": "...", "updated_at": "...", "resolved_at": null}}
{"type": "resync_required"}
```

**ResyncRequired:** Sent when server detects client may have missed messages. Client should refresh data.

`mitigation_created` and `mitigation_updated` carry the [mitigation response](#get-mitigation)
shape in `mitigation`, including the `blackhole` object for blackholes. Every
new mitigation, from a detector or from `POST /v1/mitigations` (including a
manual blackhole), broadcasts `mitigation_created`. `mitigation_created`
carries the full top-level `correlation` when available; `mitigation_updated`
carries its list form. Both carry the list form of `policy_decision` when
available. `mitigation_expired` and `mitigation_withdrawn` carry only the UUID
string `mitigation_id`. Fetch the detail for the admission snapshot.

`diversion_updated` carries a [diversion](#manual-scrubber-diversion) after
admission, withdrawal and each durable lifecycle transition, including
`return_rule` and `return_export_observation` for a pair; a steady renewal
sends nothing. `scrubber_updated` carries one profile's readiness and arm state,
the same object as `GET /v1/scrubbers` `profiles`, after re-arm and each
lifecycle pass. `operations_incident` carries the full incident snapshot after
an incident opens, its active causes or `detail` change, or it resolves; `kind` is
`controller` or `detector`, `status` is `open` or `resolved`, `causes`
lists codes for that class (`withdrawal_pending`, `speaker_observation`,
`reconciliation_failing`, `router_session_down` for `controller`; `detector_silent`,
`detector_traffic_stale` for `detector`), and `detail` is omitted unless
present. It is sent after the database commit. None replaces a
refresh after `resync_required`.

Event ingestion is not a frame type: the feed carries mitigation and scrubber
lifecycle changes, and event lists retain their periodic API refresh.

---

## Audit Log

### List Audit Entries

```http
GET /v1/audit
Authorization: Bearer <token>
```

**Query Parameters:**

| Param | Type | Description |
|-------|------|-------------|
| `limit` | integer | Max results (default 100, max 1000) |
| `cursor` | string | Opaque `a1` continuation from the previous `next_cursor` (maximum 128 bytes) |
| `action` | string | Exact action name, such as `create` or `withdraw` |
| `actor_type` | string | `operator`, `detector` or `system` |
| `actor_id` | string | Exact recorded identifier, such as `token:monitor` |
| `operation_id` | UUID | Exact `details.operation_id` |
| `victim_ip` | string | Exact address or network in `details.victim_ip` or on the targeted mitigation. No containment matching. |
| `q` | string | A valid address or network works like `victim_ip`. Otherwise, a literal substring of the audit ID, action, actor type or ID, or target type or ID. Ignores ASCII case. `%` and `_` are ordinary characters. |
| `include_actions` | boolean | `true` adds `actions`, a sorted list of distinct action names across the whole log, independent of filters and cursor. Omit on subsequent pages to avoid another scan. |
| `start` | string | RFC3339 start (inclusive); see [list filters](#list-filters) |
| `end` | string | RFC3339 end (exclusive); see [list filters](#list-filters) |
| `target_type` | string | Exact, case-sensitive target type such as `mitigation`, `event` or `safelist`; 1-256 UTF-8 bytes without NUL |
| `target_id` | string | Exact, case-sensitive target identifier such as a mitigation UUID; 1-256 UTF-8 bytes without NUL |

Requires Operator or Admin. The log covers every POP in the database.
All filters must match. Action, actor ID and target filters are case-sensitive.
Those values and `q` take 1–256 UTF-8 bytes without NUL. Names are open-ended:
a well-formed name absent from the log matches nothing. `q` never searches
arbitrary details. The server normalizes the supplied UUID and address or
network. `operation_id` only matches entries that record that operation.
Invalid addresses in `victim_ip`, networks with host bits in `victim_ip`,
conflicting addresses in `q` and `victim_ip`, invalid UUIDs and unknown
actor types return `400`.

`GET /v1/audit?q=203.0.113.10` includes withdrawals, expirations and every
other action targeting a mitigation for that address, even when the audit
details omit the address. Each entry returns `victim_ip` from the recorded
details first, then from the matching mitigation ID when `target_type` is
`mitigation`. If neither is available, `victim_ip` is null. Searches match
equivalent IPv6 spellings and IPv4-mapped hosts. The response preserves
the recorded spelling and the original details.

`target_type` and `target_id` apply independently; pass both to list one
target's history, for example
`GET /v1/audit?target_type=mitigation&target_id=7f72a903-63d1-4a4a-a5db-0517e0a7df1d`.
An empty, oversized or NUL-containing value returns `400`.

Results order by `(timestamp, audit_id)` descending, including tied timestamps.
Copy `next_cursor` unchanged with the same filters; omit `cursor` to start a fresh
listing. Malformed, oversized, wrong-endpoint and superseded timestamp-only
cursors return `400` with a JSON `error`. Restart from the first page to obtain a
current audit cursor. Filters apply before pagination. Undecodable eligible stored rows
cause `500`, including the lookahead row used for
`has_more`. Unfiltered pages and lookups by `target_type` and `target_id`
together, with only `limit` or `cursor` for paging, bypass the search queue.
Other filters and action discovery share two search slots. The five-second
read budget includes time waiting for a slot. A timeout returns `503` with
`code: "storage_unavailable"`. Narrow the time range and retry.

For export, keep requesting pages until `has_more` is false and
`next_cursor` is null. This is **not a snapshot**. Entries added ahead of
the cursor won't appear on later pages. Older inserts can appear and
entries removed during the walk can disappear.

**Response:**

```json
{
  "entries": [
    {
      "audit_id": "f4f0f8f1-d715-4ec3-ae8d-f695f5cd4e1a",
      "victim_ip": "203.0.113.10",
      "timestamp": "2026-01-18T10:31:00Z",
      "schema_version": 1,
      "actor_type": "operator",
      "actor_id": "jsmith",
      "action": "withdraw",
      "target_type": "mitigation",
      "target_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
      "details": {
        "reason": "false positive"
      }
    }
  ],
  "count": 1,
  "next_cursor": null,
  "has_more": false
}
```

Every admitted mitigation writes one `create` entry in the same database
transaction as its row, so neither exists without the other. This covers manual
creation, `/v1/events`, `/v1/events/batch` and the Alertmanager, FastNetMon and
generic webhook adapters, in both enforced and dry-run modes. `target_id` is the
mitigation ID. A manual creation has `actor_type: "operator"` and the operator's
username. A detector creation has `actor_type: "detector"`, the event's `source`
as `actor_id` (the adapter name for a generic webhook) and the triggering
`event_id` in `details`:

```json
{
  "actor_type": "detector",
  "actor_id": "fastnetmon",
  "action": "create",
  "target_type": "mitigation",
  "target_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
  "details": {
    "pop": "iad1",
    "customer_id": "cust_example",
    "victim_ip": "203.0.113.10",
    "scope": { "dst_prefix": "203.0.113.10/32", "protocol": 17, "dst_ports": [53] },
    "action_type": "police",
    "action_params": { "rate_bps": 5000000 },
    "ttl_seconds": 120,
    "expires_at": "2026-01-18T10:33:00Z",
    "origin_mode": "enforced",
    "reason": "udp_flood to DNS (playbook: udp_flood_police)",
    "event_id": "0b6a5d4e-8f0e-4d55-9a3c-6f1d2e7b9c10"
  }
}
```

A completed withdrawal writes one `withdraw` entry, or `expire` for a TTL
expiry, in the transaction that records the terminal status. This covers
operator, bulk, safelist and scheduler-completed withdrawals. `details` holds the
retained `reason` and `operation_id`, `requested_at` (when the request was
recorded), `previous_expires_at` (the scheduled expiry the operation cut short)
and `ended_at` (when the lifetime ended, equal to the mitigation's
`withdrawn_at`). The actor, reason and operation ID are always those of the
request, even when reconciliation or a retry completes it later. Entries
written before `requested_at`, `previous_expires_at` and `ended_at` were added
omit them.

```json
{
  "actor_type": "operator",
  "actor_id": "jsmith",
  "action": "withdraw",
  "target_type": "mitigation",
  "target_id": "7f72a903-63d1-4a4a-a5db-0517e0a7df1d",
  "details": {
    "reason": "jsmith: false positive",
    "operation_id": "3c2d9a51-0f7e-4b8e-9a6d-2f1c0b7e4d93",
    "requested_at": "2026-01-18T10:30:00Z",
    "previous_expires_at": "2026-01-18T10:33:00Z",
    "ended_at": "2026-01-18T10:31:00Z"
  }
}
```

A repeat event that extends an existing mitigation's TTL is not a creation and
writes no audit entry; the mitigation's `last_event_id` and `expires_at` record
it. A renewal while the event's own playbook waits keeps `last_event_id`, so
look for the mitigation in that event's `outcome_mitigation_ids`. Rejected admissions, including guardrail, quota and
`max_new_per_minute` rejections, write no `create` entry. Event rules refused
by an active quota write `reject_rule` entries targeting their event, with
`scope`, `scope_hash`, `action_type`, `quota_type`, `current`, `max` and
`reason`. These also cover refusals within a partially admitted event.
Audit write failures are logged; admitted rules remain visible in the response.

`prefixd_event_rule_quota_rejections_total{quota_type,rule_kind,action_type}`
counts each event rule refused by an active quota. `rule_kind` is
`source_ports`, `fragment` or `other`; exact scopes are in responses and audit
entries, avoiding per-victim metric labels.

#### Event refusal audit

A detector event refused by a guardrail or a conflict writes a `reject` entry
with `actor_type: "detector"`, `actor_id` set to the event `source`,
`target_type: "event"` and `target_id` set to the event UUID. `details` holds
`external_event_id`, `victim_ip`, `customer_id` (null outside the inventory),
`vector`, `outcome`, `guardrail` (the
`prefixd_guardrail_rejections_total` reason, such as `Safelisted`,
`QuotaExceeded` or `DetectorPrefixNotAllowed`, or `Conflict`), `reason` (the error the
detector received) and `stored`. When `stored` is `false` the refusal came
before storage and `target_id` names no event row. `renewed` is present when a
[smaller rule was renewed](#rule-renewed-after-a-refusal), and
`renewal_unconfirmed` holds a mitigation ID when the database didn't confirm the
renewal. This entry is written in
addition to any `reject_rule` entries for the same event.

Every blackhole add the speaker accepts, at admission and on repair or leased
re-add, writes an `announce` entry targeting the mitigation, with
`actor_type: "system"`, `actor_id: "speaker"` and `details` `prefix`,
`next_hop`, `owner` and `outcome`. `outcome` is what the speaker reported
against its previous local route at the key: `created`, `replaced`, or
`unknown` when it reported none. An `unchanged` add, a re-add of a route the
speaker still held, changed nothing and is logged without an entry. It is
local acceptance only, not export or router enforcement. A failed add writes
no entry, and a failed audit write is logged without failing the add.

Orphan cleanup of a blackhole route left after controller downtime writes a
`withdraw` entry targeting the mitigation, with `actor_type: "system"`,
`actor_id: "reconciler"` and `details` `reason` (`orphaned after controller
downtime`), `operation_id: null` (there is no withdrawal request),
`pop`, `prefix`, `next_hop`, `owner`, `communities` and `large_communities`.
Communities appear as `ASN:value` and `global:local1:local2` strings. An
absent, changed, foreign, expired or ambiguous route writes no entry.

#### Account actions

Identity management writes these rows in the same transaction as the change:

| Action | Target type | Target ID | Details | Actor |
|--------|-------------|-----------|---------|-------|
| `operator.create` | `operator` | new operator ID | `username`, `role` | signed-in Admin username, or `prefixdctl` |
| `operator.delete` | `operator` | deleted operator ID | `username`, `role` | signed-in Admin username |
| `operator.password_change` | `operator` | operator ID | `username`, `self` | account username for a self-change, Admin username for a reset |
| `sso_account.create` | `sso_account` | `oidc:<account_id>` | empty (`{}`) | same as target |
| `sso_account.restore` | `sso_account` | `oidc:<account_id>` | empty (`{}`) | same as target |
| `sso_account.delete` | `sso_account` | `oidc:<account_id>` | empty (`{}`) | signed-in Admin username |

The first directory sign-in creates an account. A sign-in that reactivates a
deleted account records a restore with the same ID. Sign-ins to an active
account write neither row. If the audit write fails, the grant and account
change both roll back. The audit row does not prove that the browser received
a session.

A directory Admin's username in the Actor column is its permanent
`oidc:<account_id>` identity, not an IdP login name. Creating and revoking API
tokens write `api_token.create` and `api_token.revoke` as described under
[API token management](#api-token-management). No account audit row records a
password, password hash, token secret, session ID or directory issuer or
subject. A failed audit write rolls back the account change.

---

## Metrics

### Prometheus Metrics

```http
GET /metrics
```

This endpoint is unauthenticated on the API listener, for trusted-network
scrapes. Default Compose does not publish that listener; nginx and the dashboard
proxy do not forward metrics. Prometheus scrapes `prefixd:8080` internally.
See [monitoring access](../how-to/deployment.md#monitoring).

`prefixd_attack_already_ended_total` counts confirmed `attack_already_ended`
decisions without labels. A resend does not increment it.

`prefixd_outgoing_only_total` counts newly stored [outgoing-only bans](#outgoing-reports)
without labels. A resend does not increment it. A lost database reply at
commit can leave a stored event uncounted; use the events list for the record.

`prefixd_events_not_owned_total{source}` counts bans recorded with outcome
`not_owned`, not attempts. Resending a completed event ID does not count
again. A report without an ID can create a new event on every submission.
A lost database reply when the outcome commits can leave a stored event
uncounted, so the events list is the full record.
The controller exports zero at startup for `fastnetmon`,
`fastnetmon-hostgroup`, `alertmanager` and `other`. All other source names
share `other`; filter `GET /v1/events?outcome=not_owned` to see the original
source and destination. The counter resets on restart.

After the outcome write succeeds, `event.not_owned` warns matching
destinations at most once an hour per source and /24 or /48 while the
pair stays in memory. The [warning limit](../how-to/alerting.md#choose-events-per-destination)
does not suppress stored outcomes or counter increments.

Returns Prometheus text format:

```
# HELP prefixd_mitigations_active Current active mitigations
# TYPE prefixd_mitigations_active gauge
prefixd_mitigations_active{action_type="discard",pop="iad1"} 5

# HELP prefixd_http_requests_total Total HTTP requests
# TYPE prefixd_http_requests_total counter
prefixd_http_requests_total{method="POST",route="/v1/events",status_class="2xx"} 1543

# HELP prefixd_http_rate_limited_total HTTP requests rejected with 429 by the rate limiter, by request class
# TYPE prefixd_http_rate_limited_total counter
prefixd_http_rate_limited_total{class="ingest"} 12
```

### HTTP request series

| Metric | Labels | Meaning |
| --- | --- | --- |
| `prefixd_http_in_flight_requests` | `method`, `route` | Requests currently executing in the HTTP middleware. Decremented on normal completion and when a client disconnects before a response is sent. |
| `prefixd_http_requests_total` | `method`, `route`, `status_class` | Completed and canceled HTTP requests. `status_class` is one of `1xx`, `2xx`, `3xx`, `4xx`, `5xx`, or `canceled`. |
| `prefixd_http_request_duration_seconds` | `method`, `route`, `status_class` | Request latency in seconds (or time waited before disconnect when `status_class="canceled"`). |

Scrapes of `/metrics` are excluded from these three series. When a client
disconnects while a request is still running, the middleware's drop guard
lowers `prefixd_http_in_flight_requests` and records the canceled request under
`status_class="canceled"` so client timeouts remain visible in total request
rate and duration histograms without triggering `status_class="5xx"` alerts.

### Alerting series

| Metric | Labels | Meaning |
| --- | --- | --- |
| `prefixd_alerts_sent_total` | `destination`, `status` | Final delivery outcomes (`success` or `error`) per destination type; one per delivery, not per attempt |
| `prefixd_alerts_dropped_total` | `destination` | Deliveries dropped because that destination's alert queue was full. `destination` is the fixed platform type (`slack`, `discord`, `teams`, `telegram`, `pagerduty`, `opsgenie`, `generic`) |

Each configured destination has its own in-flight limit of
`max(1, 64 / configured destinations)` deliveries, keeping total in-flight
deliveries at or below 64, or one per destination when more than 64 are
configured. A full destination drops only that alert's delivery to it; other
destinations still receive the alert. The log line and counter for a dropped
delivery never include the destination's URL, token or configured name. A test
alert reports a full destination as an error for that destination. The
`status="error"` and dropped series are exported at `0` for every destination
type from startup, so the first failure or drop is visible to `increase()`.

### Self-observability and quota series

| Metric | Labels | Meaning |
| --- | --- | --- |
| `prefixd_build_info` | `version` | Running package version, value `1`. Present in enforced, dry-run and standby scrapes. |
| `prefixd_quota_usage` | `quota_type`, `pop` | Active usage from the last successful quota read. `quota_type` is `pop`, `global`, and when blackholes are enabled `blackhole_pop` or `blackhole_global`; `pop` is the configured POP for per-POP types and empty for global types. |
| `prefixd_quota_limit` | `quota_type`, `pop` | Configured limit for the same quota, read from the running configuration at scrape time. `0` refuses every admission for that quota; `PrefixdQuotaNearLimit` ignores zero limits. |
| `prefixd_quota_read_ok` | none | `1` if the latest read succeeded, `0` if it failed or timed out. |
| `prefixd_quota_last_success_timestamp_seconds` | none | Unix time of the last successful quota read. |

The active controller samples all four quotas every 15 seconds in one bounded
read-only database transaction, concurrently with its withdrawal and automation
samples; it takes no lifecycle lock. Usage shares admission's predicates and
return-leg weighting: FlowSpec usage counts active and escalated FlowSpec
mitigations plus outstanding scrubber diversion rules (a return-leg pair counts
two), while blackholes use their own active rows and never consume FlowSpec
slots. Customer, detector-prefix and source-only quotas are not exported as
gauges. `prefixd_quota_usage` and `prefixd_quota_limit` are absent on standby
and before the first successful read. A failed read sets
`prefixd_quota_read_ok` to `0` and retains the last successful usage and
timestamp; it never exports a failed read as zero. The shipped
[quota alerts](../how-to/grafana.md#operational-alerts) require fresh successful
reads.

### Detector heartbeats

Only the active controller publishes these counts, including in dry-run.
Every state has a series, even when the count is zero. A token-store outage
moves watches to `unknown` and monitored traffic to `unobserved`. A scrape
reads local evidence without querying the database.

| Metric | Labels | Meaning |
|---|---|---|
| `prefixd_detector_watches` | `state` | Watches `waiting`, `current`, `silent` or `unknown`. |
| `prefixd_detector_traffic` | `state` | Watches expecting traffic counters only: `waiting`, `current`, `stale` or `unobserved`. |

### API token expiry

In `credentials` mode the active controller samples once a minute, including
on acquisition and in dry run. The read has a three-second deadline. A scrape
reads one snapshot and never queries the token table.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `prefixd_api_token_expiry_monitoring_enabled` | none | `1` for an active credentials controller outside shutdown; otherwise `0`. |
| `prefixd_api_token_expiry_sample_success` | none | `1` if the latest read succeeded, `0` on error or timeout. Absent before the first result. |
| `prefixd_api_token_expiry_last_success_timestamp_seconds` | none | Unix time at the start of the last successful sample. |
| `prefixd_api_token_expiry_count` | `scope`, `window` | Unrevoked tokens bound to this POP or usable on any POP in the database. |

The last three metrics are absent when monitoring is disabled. Each new
tenure starts without counts or a timestamp. A failed read retains both from
the last success in this tenure. A successful read includes zeros for all
empty buckets. The nine series pair `ingest`, `operator` and `admin` with:

- `soon`: still valid and expires in at most 14 days.
- `expired_recent_use`: expired at or before the sample, at most 14 days
  ago, with `last_used_at` in the past 14 days (inclusive).
- `expired_other`: expired in the same interval with an older or absent stamp.

Each day is 24 hours. Revoked, nonexpiring and older expired tokens do not
count. No credential identifiers appear in these metrics. See the
[API token expiry alerts](../how-to/grafana.md#api-token-expiry-alerts).

### Speaker series

Speaker metrics keep their existing names and add a `backend` label. Its bounded
values are `rustbgpd`, `gobgp`, `mock`, and `other` for third-party adapters.
Endpoints, owners, targets and user-supplied backend names are never label values.
Update queries that depend on the previous label sets when upgrading.

| Metric | Labels | Meaning |
| --- | --- | --- |
| `prefixd_announcements_total` | `backend`, `status` | Successful local add (`announced`) or completed withdrawal (`withdrawn`), for FlowSpec and blackholes |
| `prefixd_announcements_latency_seconds` | `backend` (plus histogram `le`) | Latency recorded by the successful add and withdrawal paths |
| `prefixd_bgp_session_up` | `backend`, `peer` | Last complete peer observation: `1` for Established, `0` for another known state |
| `prefixd_speaker_capability` | `backend`, `capability` | `1` if the backend supports the capability, `0` otherwise |

`prefixd_rustbgpd_read_aborts_total{read,outcome}` counts discarded attempts
when rustbgpd returns `ABORTED` or prefixd detects a changed page version or
total. `read` is `ListReceivedRoutes`, `ListFlowSpecRoutes`,
`GuardedListFlowSpecRoutes` (the guarded inventory), `ListPathExportDispositions`,
`ListFlowSpecExportDispositions`, `BatchListPathExportDispositions` or
`BatchListFlowSpecExportDispositions`. All series start at zero.

Each family or export walk reports its aborts when it ends. `recovered`
means a restart completed the walk. `failed` means it did not complete,
including timeout or cancellation. Two aborts followed by success count
as two recovered attempts, not two failed reads. The counter does not
identify which change invalidated the speaker's view.

The selected backend's announcement counters and histogram start at zero.
Every metrics scrape refreshes capabilities from local adapter state without a
speaker RPC. Capability values match health detail's `speaker.capabilities`:
`rule_reader`, `peer_observer`, `daemon_health`, `blackhole`, `blackhole_lease`,
`blackhole_export`, `flowspec_export`, `flowspec_source_prefix`, `flowspec_source_ports`,
`flowspec_icmp_type`, `flowspec_icmp_code`, `flowspec_fragment`,
`flowspec_packet_length` and `flowspec_tcp_flags` (the last seven correspond to
`flowspec_match` fields). Lease capability identifies backend
support even when leases are disabled. GoBGP reports `0`.
Capability is availability, not current health, a live lease, export or router
installation; use the separate lease-state and export series for those stages.

A successful complete peer inventory retires samples for omitted peers; a
successful empty inventory removes every peer sample. Unsupported observations,
stream failures, malformed rows and other failed reads retain the last complete
snapshot. Retained `1` values can therefore be stale during observation failure;
an error is never converted to a successful empty result or a guessed down state.
The capability gauge identifies an unavailable observer, not freshness of a
supported observer. The Grafana session panel uses an instant query so retired
peers are not displayed from historical samples.

`prefixd_playbooks_observing` counts the loaded playbooks that only
[observe](configuration.md#observe-a-playbook-before-enforcing-it). Playbook
names are in the health detail, not in labels.
`prefixd_observed_rules_total{result}` counts the rules recorded for them; none
was installed. `prefixd_observations_dropped_total{reason}` counts the bans and
unbans that were not recorded: `queue_full`, `too_large` with port lists over
16 KiB, `failed` after four attempts, or `stale_turn` when the controller fence
was lost. Real rules are unaffected.
`prefixd_observation_queue_length` is the number that wait.

`prefixd_controller_fence_active` is `1` while this controller holds its POP's
fence and `0` in standby. Alert when no controller for a fence domain reports
`1`. Use a trusted scrape label `fence_domain` shared only by replicas for
the same deployment, POP and speaker target.

The following gauges have no application labels. `prefixd_operational_monitoring_enabled`
is `1` in enforced mode and `0` in dry run or during shutdown.
`prefixd_controller_draining` changes from `0` to `1` on shutdown, while
the controller still holds its fence. `prefixd_observation_freshness_seconds`
is the larger of 120 seconds and three reconciliation intervals. Other gauges
below are absent on standby and until observed in the current fence tenure.
Scrapes and health requests do not run the observations.

| Metric | Meaning |
|---|---|
| `prefixd_operational_active_seconds` | Monotonic time since this controller acquired the fence. Resets on takeover, even if no scrape saw the intervening standby. |
| `prefixd_withdrawal_sample_success` | Latest pending-request read succeeded (`1`) or failed (`0`), including timeout, unavailable spare connection or target mismatch. |
| `prefixd_withdrawal_last_success_timestamp_seconds` | Unix time of the last successful read. |
| `prefixd_automation_paused{pop}` | Automatic mitigations are [paused](#automation-pause) (`1`) or were read as active (`0`). Absent on a standby controller, before the first read and after a failed read: no series is unknown, not active. |
| `prefixd_open_attacks{pop,coverage}` | [Open attacks](#open-attacks) by `coverage`: `all`, `some`, `none` or `unknown`. Read every five seconds. Absent on a standby controller, before the first read and after a failed read, so zero always means none. Only `unknown` is absent while a long-running ban or a slow read hides whether attacks without an answer are unknown. |
| `prefixd_withdrawals_pending` | Incomplete withdrawal requests for this POP, including local-only work. An unban on hold does not count until it becomes a request. |
| `prefixd_withdrawal_oldest_age_seconds` | Age at the last successful read, zero for an empty queue or a future oldest request. Absent until a successful read starts after the first completed reconciliation pass of this tenure. |
| `prefixd_speaker_observation_supported` | `1` if the reconciler could attempt a peer-session read, `0` if unsupported. Not a success flag. |

Two counters track [open attack renewal](configuration.md#open-attacks):
`prefixd_attack_rules_renewed_total` counts rules whose new expiry the database
confirmed. `prefixd_attack_renewal_failures_total` counts failed passes, including
timeouts. Neither measures speaker lease renewal or router enforcement.

An independent task samples withdrawals every 15 seconds. It uses an idle
connection first. With spare capacity it can spend up to 500 ms opening a
connection within the 3-second sample limit. On error, count and age retain
the last successful sample. Check the success flag and timestamp before using
them. A pending request does not prove a route remains installed.

If a request is dated after the database observation time, prefixd warns at
most once every five minutes per active tenure. Check clock synchronization
between the controller, database and Prometheus.

Both `prefixd_speaker_observation` and `prefixd_reconciliation` have these
suffixes:

| Suffix | Meaning |
|---|---|
| `_last_completed_timestamp_seconds` | Unix time of the latest completed attempt or unsupported capability check. |
| `_consecutive_failures` | Failed completions since the last success or fence acquisition. Slow passes do not reset the count. |
| `_failure_span_seconds` | Monotonic seconds between the first and latest failure in that run, not time since the last scrape. |

Unsupported peer observation omits the last two gauges. A complete read
succeeds even with no peers or only Idle peers. Peer read failures do not
themselves fail reconciliation. `prefixd_reconciliation_runs_total{status}`
counts each finished pass once (`success` or `error`), including maintenance
stages. Errors limited to collecting export evidence appear in the export
metrics, not as pass failures.

`prefixd_blackhole_detector_unleased` is `1` when enforced detector blackholes
run without the rustbgpd injection lease, matching health detail's
`speaker.detector_unleased`. The shipped
[availability alerts](../how-to/grafana.md#availability-alerts) use these
gauges.

`prefixd_blackhole_replaced_total{pop}` counts unleased blackhole adds from
admissions and reconciliation repairs that returned `replaced`: the add
overwrote a different local route at the prefix. At admission, that route
appeared between the pre-read and add. It has only the configured POP label, and that series is
exported at `0` from startup. Created, unchanged, leased and failed adds
do not increment it. The counter records local RPC outcomes in this process,
not a current-conflict gauge or router enforcement. The shipped
[`PrefixdBlackholeReplaced`](../how-to/grafana.md#replacement-conflict-alert)
alert fires when it increased in the last hour and clears about an hour after
the last replacement. Audit and error logs identify the affected prefix.

With [leased blackholes](configuration.md#leased-blackholes),
`prefixd_injection_lease_renewals_total{result}` counts renewals by `success`,
`not_live` (the speaker refused the generation, which triggers a full
re-add) and `error`. A renewal that stops at the
[TTL bound](../adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)
sends no RPC and increments none of them; health detail reports
`renewal_stopped: "ttl_bound"` instead. `prefixd_injection_lease_state{state}`
is one-hot over `none`, `live`, `renewal_failing`, `estimate_lapsed`,
`expired`, `unknown`, `not_renewing` and `standby`: `1` for the current state
and `0` for every other label. It is built from one snapshot per scrape,
matching health detail's `speaker.lease.state` at that scrape, so a stalled
renewal task cannot leave it at `live` and overlapping scrapes cannot leave
the vector non-one-hot. Both series exist with zero values in every deployment.

`prefixd_leased_mitigations_active{pop}` counts active enforced FlowSpec and
blackhole intent recorded under this controller's injection owner in the last
complete inventory. It is absent before the first successful read, explicitly
zero after a successful empty read, and retained after a failed read. Pending,
dry-run, unleased and foreign-owner rows are excluded. It counts database
intent, which can include overdue rows awaiting cleanup, not installed routes.

`prefixd_injection_lease_renewal_overdue` is refreshed on every metrics scrape
without database or speaker calls. It is `1` when the keeper has no generation,
renewal is disabled or stopped at its TTL bound, or two configured renewal
intervals elapsed since the last successful add, renewal or live-lease adoption.
Elapsed time uses the monotonic clock, including when the renewal task is
stalled. It is `0` when no lease keeper is configured. A live-lease adoption
proves the generation exists but does not measure its remote deadline; this
metric reports local renewal risk, not remaining speaker lease time. It stays
independent of the owner confirmation read and of `estimate_lapsed`, `unknown`
and `expired`, so a failed or unsupported confirmation still leaves renewal
risk visible. The
[leased outage alert](../how-to/grafana.md#availability-alerts) combines it with
leased intent and scrape health, preserving instance and POP labels.

Series labelled `action_type` (`prefixd_mitigations_active`,
`prefixd_mitigations_created_total`, `prefixd_mitigations_expired_total` and
`prefixd_mitigations_withdrawn_total`) use `blackhole` for blackholes. Blackhole
gauges count database state, not router enforcement. A refused
[manual blackhole](#manual-blackhole) or detector blackhole increments
`prefixd_guardrail_rejections_total` with one of these `reason` values:

| `reason` | Refusal |
| --- | --- |
| `BlackholeDisabled` | `blackhole.enabled` is false |
| `BlackholeQuotaExceeded` | `blackhole.max_active_per_pop` or `blackhole.max_active_global` is full |
| `BlackholeNotOwned` | The victim is not in inventory |
| `BlackholeSafelisted` | The victim is safelisted |
| `InvalidBlackhole` | The victim is not a usable host address or is a configured next hop, or its family has no next hop |
| `TtlRequired`, `TtlOutOfBounds` | The TTL is zero or above `blackhole.max_ttl_seconds` |
| `NewMitigationRateExceeded` | `quotas.max_new_per_minute` is reached |
| `BlackholeSourceNotAllowed` | A detector event matched a blackhole step, but its `source` is not in `blackhole.detector_sources` |

`prefixd_reconciliation_repairs_total{status}` counts repairs of missing or
different local announcements, and `prefixd_lease_readds_total{status}` counts
leased ones sent again although the speaker held them unchanged, both by RPC
outcome (`success` or `error`). See
[what each one means after a restart](speaker-backends.md#released-controller-qualification).

`prefixd_unknown_local_routes{kind}` counts local speaker routes prefixd does
not own, by `kind` (`blackhole` or `flowspec`), from the last successful read.

[Export evidence](speaker-backends.md#export-evidence) (rustbgpd) sets three
gauges after each reconciliation pass, with bounded labels only, never a peer
or prefix: `prefixd_blackhole_export_peers{disposition}` sums Established-peer
rows of active enforced blackholes by `committed`, `withheld` and `pending`;
`prefixd_blackhole_unexported{reason}` counts blackholes committed to no
Established peer by the `warning.reason` values above; and
`prefixd_blackhole_export_read_errors` counts blackholes whose read failed.
The peer and reason gauges exclude failed reads and previous ownership epochs,
so a warning from either cannot keep the blackhole alert firing. They do not
compare peer sessions: after a peer change, a warning stays counted until the
next pass. Read-error gauges
continue to count attempted read failures;
ownership loss alone does not invent a failed RPC. `committed` is Adj-RIB-Out state, not enforcement. The shipped
[`PrefixdBlackholeNotExported`](../how-to/grafana.md#export-alerts) alert uses
the two-minute maximum of the reason gauge. `PrefixdBlackholeExportUnknown`
fires after one minute of read errors on the active controller.

FlowSpec uses separate `prefixd_flowspec_export_peers{disposition}`,
`prefixd_flowspec_unexported{reason}` and `prefixd_flowspec_export_read_errors`
gauges with the same bounded labels and evidence limits.
`prefixd_flowspec_active_by_family{family}` counts saved intent for
`ipv4_flowspec`, `ipv6_flowspec`, `l3vpn_ipv4_flowspec` and
`l3vpn_ipv6_flowspec`; it does not prove export or enforcement. Candidate-inventory
failure counts all retained keys as read errors, or one inventory-level failure
when no keys are known yet; it clears current disposition counts. Failed FlowSpec reads
retain peer rows in detail for inspection but contribute no current disposition
counts. Both route kinds share the rotating 10-second pass budget. Every scrape checks
the held ownership epoch while encoding, so loss and regain cannot expose old
committed or unexported gauges before another reconciliation pass. No shipped
alert uses the new FlowSpec gauges yet.

See [FEATURES.md](../../FEATURES.md#prometheus-metrics) for full metric list.

---

## Incident Reports

### Generate Incident Report

```http
GET /v1/reports/incident?mitigation_id=<uuid>
GET /v1/reports/incident?ip=<ip>
Authorization: Bearer <token>
```

Generates a markdown incident report for the selected mitigation's exact stored
target, or for a bare host IP. Exactly one of `mitigation_id` or `ip` must be
provided; `ip` does not accept CIDRs. Source-only VPN mitigations have no
destination target and return `400`. For a CIDR mitigation, the report selects
only rows with that exact canonical destination. It does not substitute the
network address, include host events, or aggregate hosts and overlapping
prefixes. Customer context follows the mitigation's saved owner when recorded;
a saved service ID is always reported, with its name only when the inventory
lists that ID under that customer, and no service is inferred from the first
address. A removed customer prints its saved ID in place of a name. For a host
report by IP, customer context comes from a listed asset or a customer prefix
and service context comes only from a listed asset.

The report includes a summary, chronological timeline, host events with peak
traffic when applicable, mitigation matches/actions/expiry/durations, and audit
trail. It identifies saved intent and leaves router enforcement unobserved.

The report selects the newest 100 mitigations and, for a host report, the newest
1,000 events for the exact stored target. It selects up to the newest 1,000
audit entries whose target is one of those mitigations or events, filtered in
SQL before the limit is applied, so newer audit rows for other targets do not
hide this incident's trail. When any of these limits cuts the selection short,
the report states the limit and that older rows are omitted. An undecodable
mitigation within the mitigation selection returns `500` rather than a
successful report missing that row. Mitigations for other targets or outside
that limit do not affect the selection.

The report requires only authentication and stays available to every role.
Operator and Admin reports include audit actors and withdrawal reasons. Below
Operator, audit actors are omitted from the timeline and audit trail, and
operator and unverified withdrawal reasons are omitted from the timeline;
automatic reasons remain visible. Audit timestamps, actions and
targets remain.

**Response:** `200 OK` with `Content-Type: text/markdown`

The response body is a markdown document suitable for pasting into Slack, email, or Jira.

| Status | Meaning |
|--------|---------|
| 200 | Report generated |
| 400 | `validation_failed`: supply exactly one of mitigation_id or ip and a destination target |
| 401 | `authentication_required`: authentication required |
| 403 | `forbidden`: insufficient privileges |
| 404 | `not_found`: no such mitigation |
| 500 | `internal_error`: report data could not be loaded or decoded |

### List Addresses That Sent Attacks

```http
GET /v1/reports/outgoing?start=2026-11-25T00:00:00Z&end=2026-12-25T00:00:00Z
Authorization: Bearer <token>
```

Which of your own addresses sent attacks, usually because a device was infected,
so that you can tell the customer. prefixd makes no rule for these reports and
contacts nobody. The dashboard shows the list under **History > Outgoing attacks**
([guide](../how-to/outgoing-attacks.md)). Only [outgoing reports](#outgoing-reports) that pass the
one-tenth test count, also those stored during a pause.

`start` (inclusive) and `end` (exclusive) are RFC3339 timestamps. `end` defaults
to now and `start` to 30 days before `end`. A period can have at most 90 days.

```json
{
  "start": "2026-11-25T00:00:00Z",
  "end": "2026-12-25T00:00:00Z",
  "complete": true,
  "senders": [
    {
      "address": "203.0.113.10",
      "customer_id": "cust_example",
      "customer_name": "Example Customer",
      "attack_count": 1,
      "day_count": 1,
      "max_bps": 100000000,
      "max_pps": 200000,
      "first_at": "2026-12-24T21:14:03.120482Z",
      "last_at": "2026-12-24T21:46:10.004211Z",
      "attacks": [
        {
          "first_at": "2026-12-24T21:14:03.120482Z",
          "last_at": "2026-12-24T21:46:10.004211Z",
          "kinds": ["udp_flood"],
          "max_bps": 100000000,
          "max_pps": 200000,
          "reports": 2,
          "sources": ["fastnetmon"],
          "pops": ["iad1"]
        }
      ]
    }
  ]
}
```

- **An attack** is a run of reports for one address and customer, from any
  detector or POP, each at most one hour after the one before. `day_count` is the
  number of UTC dates on which one started. Times are when prefixd stored the
  reports, not the detector's `timestamp`.
- **At the edge of the period**, only the reports inside it count, so an attack
  that crosses `start` or `end` is listed with the part inside.
- **Order:** most days first, then most attacks, then the latest report, then
  `address` and `customer_id` as text. `attacks` are newest first.
- **The customer** is the one at the time of the report, so an address that moved
  has one entry per customer. `customer_name` comes from the current inventory and
  is null if that ID is gone.
- **Without a customer** (the address was outside the inventory), the reports are
  an entry of their own with `customer_id` null.
- **One address is one entry** however the detector wrote it, because prefixd
  stores one spelling: a `/32` or `/128` and an IPv4-mapped IPv6 address become the
  plain address.
- **A report about a whole network** is an entry with the network in CIDR form; it
  is not added to the addresses in it.
- **All POPs** in the same database are included, and `pops` names those that
  received the reports.
- **`complete: false`** means more than 10,000 attacks: only the newest 10,000 are
  counted, each with all its reports in the period. So an entry can show too few
  attacks and an older sender can be missing. Ask for a shorter period.

`kinds` holds every `vector` that a report of the attack named. `max_bps` and
`max_pps` are each the highest outgoing rate of any single report, so the two can come
from different reports. The answer has no detector text and no attacked address. It is
counted from the reports that are still stored; the [documented
cleanup](../how-to/troubleshooting.md#database-growth) keeps them for 90 days. The
source address of an attack can be faked, and an address is not a person: if it is
shared or changes, look up in your own records who used it at that time.

| Status | Meaning |
|--------|---------|
| 200 | The list, empty if no address sent an attack |
| 400 | `validation_failed`: invalid timestamp, `start` not before `end`, or more than 90 days |
| 401 | `authentication_required`: authentication required |
| 403 | `ingest_token_forbidden` for an ingest token; `token_pop_mismatch` for a token of another POP |
| 503 | `storage_unavailable`: [two reads](#list-observed-rules) already run, or this one took longer than 3 seconds, for example because autovacuum of `events` is off or blocked; try again or ask for a shorter period |

---

## Error Responses

Standard `ErrorResponse` bodies follow this flat format:

```json
{
  "code": "invalid_body",
  "error": "invalid request body",
  "details": {"reason": "Failed to deserialize the JSON body into the target type: missing field `protocol`"}
}
```

`code` is a required stable snake_case value from the [error codes](#error-codes)
table and the OpenAPI `ApiErrorCode` enum; the contract is recorded in
[ADR 040](../adr/040-api-error-codes.md). `error` is the human-readable,
allowlisted message; clients branch on `code`, not on `error` text. `details` is
optional bounded context. The API strips control characters from
`details.reason` and limits it to 200 characters. `details.field` is reserved
for a later slice. If a path or query parameter cannot be decoded, JSON
routes return `400` `validation_failed`. The reason names the parameter and
category, for example `Invalid URL: id: invalid type or value`, without
repeating the submitted value. A JSON body that does not decode likewise
names the field and category, such as `ttl_seconds: invalid type or value`.
A JSON syntax error keeps only its position. Detector events, single or per
batch item, corroborator signals and the Alertmanager, FastNetMon and generic
webhook payloads refuse a repeated object key at any depth with
`duplicate field`, instead of reading the last one. That includes
`raw_details`, unknown members and vendor fields no mapping reads; in a batch
only the item with the duplicate is rejected. `retry_after_seconds`
is present for rate limiting and `event_outcome` for a duplicate ban.
`retry_after_seconds` and `Allow` headers are preserved on boundary rewrites.
Withdrawal errors also carry `withdrawal`; always read that field before
retrying. Configuration and notification preference validation lists appear
in `details.errors` with `code: "validation_failed"`. Failed batch, signal and
bulk items carry their own `code` alongside `error`. The table lists the HTTP
status for the individual cause, not the status of a mixed result. Readiness,
automation and preview failures keep their status or outcome fields and add
`code`. Empty or non-JSON errors on `/v1` use the standard shape without
changing status or headers.

When the database could not complete a request, `error` is the fixed message:

```
The database could not complete the request; check the current state before retrying.
```

The database's own error text stays in the controller log. Check current mitigations, events and audit entries before retrying. Per-item errors in batch event, Alertmanager and webhook responses use the same fixed message. The admission preview and scrubber API keep their own fixed messages for failures they hide.

### Error codes

Every code below has one HTTP status from `ApiErrorCode::status()`, except the
two fallback codes: `validation_failed` may carry any `4xx` status that has no
specific code, and `internal_error` any `5xx` status except `503`. A response
keeps its status; it is never rewritten to fit a code. Codes are never reused;
adding a code is additive. `standby` means this controller does not hold the
POP fence; another controller may be active. `fence_lost` means a request's
fence tenure ended during work and may be retried against the active
controller. A status-only route that does not have a typed cause yet uses a
generic code for its status: `validation_failed` (any other `4xx`),
`authentication_required` (401), `forbidden` (403), `not_found` (404),
`conflict` (409), `rate_limited` (429), `unavailable` (503) or `internal_error`
(any other `5xx`). The fallback never guesses a specific cause. Codes marked
**reserved** are not yet emitted.

| Code | HTTP | Meaning |
|------|------|---------|
| `validation_failed` | 400 | Invalid request, field, filter, cursor, date, scope or body value; also the fallback for a status-only `4xx` route with no specific code, which keeps its own status |
| `invalid_reason` | 400 | Invalid withdrawal reason |
| `mitigation_not_active` | 400 | Withdrawal targeted an inactive mitigation |
| `untested_provider_confirmation_required` | 400 | `confirm_untested_providers` is not exactly the selected providers without a recorded test for this address family; `details.providers` lists them |
| `malformed_json` | 400 | Request body is not valid JSON |
| `invalid_body` | 422 | JSON body does not match the schema or has missing/unknown fields |
| `config_invalid` | 422 | Configuration reload file is missing or invalid |
| `invalid_action` | 422 | FlowSpec action is invalid |
| `ttl_required` | 422 | TTL is required but absent |
| `ttl_out_of_bounds` | 422 | TTL is outside configured bounds |
| `attack_age_exceeded` | 422 | A retried ban's full TTL would exceed the maximum attack age from first receipt |
| `lifetime_cap_exceeded` | 422 | Total FlowSpec lifetime exceeds the cap |
| `prefix_length_violation` | 422 | Destination prefix length violates bounds |
| `safelisted` | 422 | Target overlaps the safelist |
| `not_owned` | 422 | Target is not owned by an inventory customer |
| `too_many_ports` | 422 | Destination port list exceeds the limit |
| `too_many_source_ports` | 422 | Source port list exceeds the limit |
| `invalid_match` | 422 | FlowSpec match is invalid |
| `fragment_match_not_allowed` | 422 | Fragment matching is disabled |
| `packet_length_match_not_allowed` | 422 | Packet-length matching is disabled |
| `tcp_flags_match_not_allowed` | 422 | TCP flags matching is disabled |
| `icmp_type_code_match_not_allowed` | 422 | ICMP type and code matching is disabled |
| `quota_exceeded` | 422 | Active mitigation quota is full |
| `new_mitigation_rate_exceeded` | 422 | Creation-rate limit is exceeded |
| `src_prefix_not_allowed` | 422 | Source-prefix matching is disabled |
| `detector_prefix_not_allowed` | 422 | Detector prefix matching is disabled |
| `detector_prefix_source_not_allowed` | 422 | Detector source is not prefix-allowlisted |
| `prefix_match_requires_ports` | 422 | Prefix rule lacks a required protocol/port match |
| `prefix_blackhole_not_allowed` | 422 | Prefix event selected a blackhole action |
| `no_allowed_ports` | 422 | No allowed ports for the service |
| `destination_ports_required` | 422 | A detector discard of a whole UDP or TCP protocol, or a ban that would extend an operator's discard of all traffic |
| `blackhole_disabled` | 422 | Blackhole mitigation is disabled |
| `invalid_blackhole` | 422 | Blackhole request is refused |
| `blackhole_source_not_allowed` | 422 | Source is not blackhole-allowlisted |
| `unsupported_flowspec_scope` | 422 | Speaker does not support the FlowSpec family |
| `no_playbook_found` | 422 | **reserved**; an event with no matching playbook is accepted (`202`, `accepted_no_playbook`). No playbook matched the event vector |
| `request_body_timeout` | 408 | Request body exceeded the 30-second read limit |
| `payload_too_large` | 413 | Request body exceeded the size limit |
| `unsupported_media_type` | 415 | Request does not use a JSON content type |
| `rate_limited` | 429 | Request was rate limited; includes `retry_after_seconds` |
| `route_not_found` | 404 | Unknown route |
| `not_found` | 404 | Resource was not found |
| `method_not_allowed` | 405 | HTTP method is not allowed for the route |
| `authentication_required` | 401 | Missing credential or session; also the fallback for a status-only 401 route |
| `invalid_credentials` | 401 | Password sign-in credentials are invalid |
| `invalid_token` | 401 | API token is malformed or unknown |
| `token_revoked` | 401 | API token was revoked |
| `token_expired` | 401 | API token expired |
| `ambiguous_authorization` | 401 | More than one Bearer Authorization header was sent |
| `webhook_signature_invalid` | 401 | Webhook HMAC header is missing or invalid |
| `session_ended` | 401 | Session ended after an account or credential change |
| `forbidden` | 403 | Authenticated principal lacks permission |
| `session_required` | 403 | Route requires a signed-in session |
| `ingest_token_forbidden` | 403 | Ingest token was used outside ingest routes |
| `token_pop_mismatch` | 403 | API token is bound to another POP |
| `source_not_bound` | 403 | Ingest credential is not bound to the claimed source |
| `login_disabled` | 403 | Password login is disabled in auth mode `none` |
| `login_disabled_mtls` | 403 | Password login is disabled in auth mode `mtls`; use a client certificate |
| `speaker_observation_unsupported` | 501 | Speaker has no local FlowSpec observer |
| `speaker_observation_failed` | 502 | Local FlowSpec observation failed or timed out |
| `upstream_unreachable` | 502 | Sent only by the dashboard proxy on upstream connection errors; the controller never emits it. Proxy timeouts answer `504` without this code, and write errors report an unknown outcome |
| `internal_error` | 500 | Unexpected internal error or unreadable stored row; also the fallback for a status-only `5xx` route other than `503`, which keeps its own status |
| `mutation_outcome_unknown` | 500 | Mutation may have committed; refresh before retrying |
| `storage_unavailable` | 503 | Database work failed, or the speaker's local blackhole inventory was unavailable before detector admission. Retry with the same event ID |
| `unavailable` | 503 | Status-derived fallback for a status-only 503 route |
| `lookup_unavailable` | 503 | Required read, lookup or safety check was unavailable |
| `standby` | 503 | This controller does not hold the POP fence; another controller may be active |
| `fence_lost` | 503 | Request's fence tenure ended during work |
| `shutting_down` | 503 | Controller is shutting down |
| `ban_admission_changed` | 503 | Pending withdrawal or mitigation changed during detector admission; resend event |
| `automation_changed` | 503 | Automation pause/resume raced a ban; resend event |
| `automation_state_unavailable` | 503 | Automation state could not be read or confirmed |
| `withdrawal_incomplete` | 503 | Detector unban completion unconfirmed. [Retry with the original ID](#retrying-after-a-connection-error); without one, check current intent before retrying |
| `withdrawal_unknown` | 503 | Initial withdrawal COMMIT reply was lost |
| `creation_unknown` | 503 | The database did not confirm a manual creation or a live blackhole change. It may have committed. Read the mitigation and audit before retrying |
| `duplicate_event` | 409 | Duplicate ban event; includes `event_outcome` |
| `conflict` | 409 | Fallback for a status-only 409; no route emits it today. Also the code of an internal operations-incident race that no route returns |
| `conflict_active_mitigation` | 409 | Active owner or mitigation already exists |
| `conflict_pending_withdrawal` | 409 | Pending withdrawal blocks the route |
| `automation_paused` | 409 | **reserved**; a paused ban is answered as a recorded event outcome, not an error. Automatic mitigations are paused at this POP |
| `conflict_untracked_route` | 409 | Untracked local route or injection-owner mismatch |
| `retired_at_admission` | 409 | Speaker refused add and the row was retired locally |
| `conflict_dry_run_owner` | 409 | Dry-run simulation owns the FlowSpec match |
| `conflict_manual_marking` | 409 | Manual marking intent cannot be extended by a detector |
| `conflict_wrong_pop` | 409 | Resource or event belongs to another POP |
| `conflict_ban_admission_unknown` | 409 | Historical ban admission outcome is unknown |
| `conflict_ownership_changed` | 409 | Ownership or inventory ownership changed |
| `conflict_speaker_target` | 409 | Speaker target ownership is missing or mismatched |
| `conflict_unban_state` | 409 | Unban replay or target state mismatched |
| `conflict_withdrawal_state` | 409 | Withdrawal intent or completion state mismatched |
| `conflict_lifetime_state` | 409 | Lifetime extension is ineligible or changed |
| `conflict_source_scope` | 409 | Persisted VPN source scope is missing or differs |
| `conflict_pair_overlap` | 409 | Victim/source overlaps live or pending intent |
| `conflict_scrubber_state` | 409 | Scrubber profile/readiness/intent conflict |
| `conflict_resource_exists` | 409 | Username, token name or identity already exists |
| `conflict_config_revision` | 409 | A configuration write's revision does not match the running copy or its file; `details.reason` is `version_changed`, `file_changed` or `restart_required`; nothing was written |
| `conflict_automation_revision` | 409 | Pause or resume `expected_revision` differs from the stored revision; nothing was written or audited |
| `takeover_unconfirmed` | 409 | A playbook save would let a discard or blackhole playbook take over from one switched to observe; `details.observe_switches` names them; nothing was written |
| `protection_loss_unconfirmed` | 409 | [Review protection loss](#confirm-protection-loss) before retrying the reload or safelist addition. Nothing changed. |
| `conflict_last_admin` | 409 | Last local Admin cannot be deleted |
| `acknowledgment_rejected` | 409 | Bulk acknowledgment item missing or ineligible |

OIDC browser routes return `303` redirects with `sso_error` values rather than
a JSON error body.

### Request body timeout

A body has 30 seconds in total to arrive, starting when the controller first reads
it. Sending more data does not extend the limit. On routes that use a session or
API token, that is after authorization, so a slow lookup uses none of it. After 30
seconds, the request gets `408` with a fixed body:

```json
{"code": "request_body_timeout", "error": "request body timed out"}
```

Nothing was accepted, so it is safe to send the same request again. Detectors should
retry with the same event ID and a limit on attempts, as they do for `503`. The
bundled FastNetMon script does this. Over HTTP/1, the connection
[closes](#connection-reuse). The limit applies only to reading the body, so it does not affect
WebSocket connections or a handler that is still working. A proxy can have its own
limits. By default, nginx reads the whole body before it contacts prefixd.

### Connection reuse

Over HTTP/1, if the request body has not been fully read when the response is
ready, the response includes `Connection: close` and the connection closes. Send the
next request on a new connection. This can happen with any status, such as an early
`401`, `403`, `404`, `408`, `413`, `429` or standby `503`. This rule does not add
the header for HTTP/2, a fully read body, a WebSocket upgrade, or a request framed
as having no body (for example, `Content-Length: 0`). An empty chunked body still
counts as unread until its terminating chunk is read.

These routes never read a request body. If you send one anyway, the connection
closes after the response: every `GET`, `POST /v1/auth/logout`,
`POST /v1/config/reload`, `POST /v1/config/alerting/test`,
`POST /v1/tokens/{name}/revoke`, `DELETE /v1/operators/{id}`,
`DELETE /v1/sso-accounts/{id}` and `DELETE /v1/safelist/{prefix}`.

The dashboard proxy can send an empty chunked body even when the browser sends
no body. On the routes above, that body is not read and the response includes
`Connection: close` over HTTP/1. The proxy passes the header on, so the client's
connection to the dashboard closes too.

**Known limit:** a client that is still sending a large body when an early response
arrives can lose that response. This header might not prevent that.

An HTTP/1 connection that stays idle for 120 seconds between requests is closed.
Clients whose connection pools close idle connections sooner, such as Go's
`net/http` and reqwest at 90 seconds, are unaffected. A client with an unbounded
pool, such as a Python `requests.Session`, can send a request onto a connection
as it closes. Set a pool idle timeout under 120 seconds, or retry as described
below. See [connection timeouts](configuration.md#connection-timeouts).

### Retrying after a connection error

A connection error or timeout does not show whether the request committed. A
resend is safe only where the controller deduplicates it:

- **Event ingest with an external event ID.** A ban resent with the same
  `event_id` from the same source is deduplicated; see
  [interrupted ban retries](#interrupted-ban-retries).
  Treat a duplicate ban's answer as "already recorded", not as a failure:
  - `POST /v1/events` and `POST /v1/signals/fastnetmon` answer `409` with
    `event_outcome`.
  - `POST /v1/events/batch` reports the item as `rejected` with the error
    `duplicate event from <source>: <id>`.
  - `POST /v1/signals/alertmanager` and `POST /v1/signals/webhook/{name}`
    report the item with status `duplicate`.
- **Unbans.** Keep reports for one address in order, including retries after
  `503`. Once the controller stores an unban, the same nonempty `event_id`
  from the same source on the same POP reuses the original targets, even if
  the reply was lost. An ID alone does not reserve targets before that commit.
  A host unban without an ID selects live rules again on every attempt.
  If a newer ban may have arrived and the earlier unban was not clearly
  stored with an ID, check the detector, active mitigations and
  [audit log](#audit-log) before resending. A late unban can withdraw the
  new rule.
- **Where the ID comes from.** On `/v1/events` and the batch route, it is the
  `event_id` field. For FastNetMon, it is `attack_uuid`. A total-hostgroup
  alert must carry one; a host alert without one is not deduplicated.
  Alertmanager derives it from each alert's `fingerprint` and `startsAt`, which
  are required. A generic webhook adapter has one only when it maps
  `fields.source_id`. An event without an ID is processed again on every resend.
- **Not deduplicated.** `POST /v1/signals/corroborator` has no event ID, so a
  resend records a second corroborating signal.
- **Other changes,** such as creating, extending or withdrawing a mitigation,
  are not deduplicated. Before you retry, read the mitigation and the
  [audit log](#audit-log), as described for
  [extending a FlowSpec lifetime](#extend-flowspec-lifetime).

### Standby controller

A controller that does not hold its POP's fence
([ADR 042](../adr/042-controller-fence.md)) is in standby. Every `POST`,
`PUT` and `DELETE` on the authenticated API routes, including event and signal
ingestion, mitigation creation, withdrawal and acknowledgement, safelist,
configuration and operator changes, returns `503` before authentication or
validation:

```json
{
  "code": "standby",
  "error": "controller is in standby: another controller holds this POP's fence; retry against the active controller"
}
```

A request that began while this controller held the fence and then lost it
answers `503` with code `fence_lost` instead of `standby`; retry against the
active controller.

`GET` requests, login, logout, `GET /v1/health` and `/metrics` keep working,
`GET /v1/ready` returns `503` and `GET /v1/health/detail` reports
`"status": "standby"`. On the single and bulk withdrawal routes, rejections
including standby carry the withdrawal error fields `code` and
`"withdrawal": "not_saved"`. A withdrawal whose intent was saved just before
the controller lost its fence answers `202` pending, or `503` with
`withdrawal_unknown` when its initial COMMIT reply was lost; its persisted
withdrawal intent stays pending for the active controller. A creation admitted
then reports an unconfirmed announcement. Retry against the active controller.

A request belongs to the controller's hold on the fence when it arrived. If the
controller loses the fence during the request, the request stops there, even if
the controller has taken the fence back:

- A creation or detector ban whose intent committed answers `202` with its
  mitigation ID and `"announcement_outcome": "unconfirmed"`. It sends no
  further add and no creation notification. If nothing committed, the answer
  is `503`, also for a refusal that was decided after the loss.
- If the speaker refused the add and the new row's local retirement committed,
  the answer stays `409`. For a detector event, the outcome is then not stored:
  a resend with the same event ID gets `409` with `not_recorded` and the retired
  mitigation's ID.
- An unban answers `503` or a withdrawal error. A recorded request stays
  pending. Follow the [unban retry rules](#retrying-after-a-connection-error).
  A single withdrawal whose
  completion had already committed keeps its `200`; one whose intent was saved
  without confirmed completion answers `202` pending; an initial COMMIT reply
  that was lost answers `503` with `withdrawal_unknown`; one that saved nothing
  answers `503` with `"withdrawal": "not_saved"`. A recorded request stays
  pending.
- A [bulk withdrawal](#bulk-withdraw-mitigations) still answers `200` with a
  result for each ID in order. Completed items stay `withdrawn`; an item saved
  before the loss is `pending`, an item whose COMMIT reply was lost is
  `unknown`, and the controller stops before later items, reporting them
  `not_saved`.
- A scrubber diversion creation or withdrawal answers `503`, even if it was
  already saved. A withdrawal error's `withdrawal` field says whether its intent
  was saved. The active controller drains a saved diversion and completes a
  saved withdrawal, so list the diversions before you retry. In dry-run a saved
  simulation is not listed and needs no cleanup: create it again.
- A [safelist addition](#add-to-safelist) still answers `201`. It lists the
  mitigations it finished withdrawing and sets `withdrawal_error`.

See
[controller fence and rolling deploys](../how-to/upgrading.md#controller-fence-and-rolling-deploys).

---

## Notification Preferences

### Get Notification Preferences

```http
GET /v1/preferences
Authorization: Bearer <token>
```

Returns the current operator's notification preferences. Preferences belong to
an operator account, so both preference routes need a signed-in session; a
token, an mTLS client and `none` mode get `403`. Defaults to all toasts enabled, no quiet hours. `quiet_hours_start` and `quiet_hours_end` are always present (as integers or `null`). They are hours from 0 to 23 without a time zone; the dashboard reads them in the time zone that browser displays. Stored legacy `mitigation.escalated` mutes are omitted from `muted_events`; other mutes and quiet hours are preserved.

**Response (operator with preferences):**

```json
{
  "muted_events": ["mitigation.expired", "config.reloaded"],
  "quiet_hours_start": 2,
  "quiet_hours_end": 8
}
```

**Response (default / no preferences saved):**

```json
{
  "muted_events": [],
  "quiet_hours_start": null,
  "quiet_hours_end": null
}
```

### Update Notification Preferences

```http
PUT /v1/preferences
Authorization: Bearer <token>
Content-Type: application/json

{
  "muted_events": ["mitigation.expired"],
  "quiet_hours_start": null,
  "quiet_hours_end": null
}
```

Updates the current operator's notification preferences. `muted_events` contains event type strings that should not produce dashboard toast notifications. `quiet_hours_start` and `quiet_hours_end` are hours from 0 to 23 without a time zone; the dashboard reads them in the time zone that browser displays. During quiet hours, only critical events produce toasts: `mitigation.created` and `operations.degraded`. `operations.recovered` obeys quiet hours. A muted event never produces a toast, critical or not. Set both to `null` to disable quiet hours. Mutes and quiet hours apply to this operator's dashboard toasts only; they never change what alert destinations receive.

**Response:** `200 OK` with no body on success.

**Validation:**
- `quiet_hours_start` and `quiet_hours_end` must both be present or both be `null` (no half-configured state)
- `quiet_hours_start`/`quiet_hours_end` must be 0-23 if present
- `muted_events` entries must be valid event types (`mitigation.created`, `mitigation.withdrawn`, `mitigation.expired`, `operations.degraded`, `operations.recovered`, `config.reloaded`, `guardrail.rejected`). `mitigation.escalated` was removed and is refused, alone or mixed, with `400` and `validation_failed` and `details.errors` guidance to remove it from `muted_events` while keeping the other mutes and settings. `guardrail.rejected` never fires and the dashboard does not offer it; `config.reloaded` mutes the dashboard's websocket resync toast, which fires when the client falls behind, not a controller configuration reload

---

## Rate Limiting

`http.rate_limit` sets one token bucket size (`burst`) and refill rate
(`events_per_second`, default 500 and 100/s). Each class except heartbeat gets its own
bucket per client, so a detector flood cannot exhaust an operator's withdrawal
or a probe:

| Class | Requests |
|-------|----------|
| `ingest` | `POST /v1/events`, `POST /v1/events/batch` |
| `preview` | `POST /v1/events/preview` |
| `heartbeat` | `POST /v1/detectors/heartbeat`: fixed 5/s, burst 50 across all clients before authentication, then one acceptance per second per source across token rotations |
| `signals` | `POST /v1/signals/*` |
| `mutation` | Every other `POST`, `PUT` and `DELETE`, including withdrawals |
| `read` | `GET` requests, including `GET /v1/health/detail` |
| `auth` | `POST /v1/auth/login`, `GET /v1/auth/oidc/login`, `GET /v1/auth/oidc/callback` and requests to unknown routes, whatever the method |
| exempt | `GET /v1/health`, `GET /v1/ready`, `GET /metrics` |

The client is the TCP peer address; IPv6 peers share one bucket per /64.
Clients behind a reverse proxy share the proxy's bucket for each class.
Event preview and heartbeat send `Retry-After` on `429`.

The two `/v1/auth/oidc/` routes redirect to `/login?sso_error=rate_limited`
instead. Other routes return:

**429 Response:**

```json
{
  "code": "rate_limited",
  "error": "rate_limited",
  "retry_after_seconds": 5
}
```

Every rejection increments `prefixd_http_rate_limited_total{class}`. The log
omits per-source heartbeat refusals. The first bucket rejection in a class logs the
warning `rate limit exceeded`, and then that class logs at most one more every
60 seconds, for all clients together:

| Field | Meaning |
| --- | --- |
| `class` | The request class |
| `client` | The address of the one request that caused this line; other clients may have been rejected too. An IPv6 client is shown as its /64 |
| `retry_after_seconds` | The wait for that request |
| `suppressed` | Rejections in this class since its previous line that logged nothing |

Only a later rejection can report `suppressed`. When a flood stops, the
rejections after its last line stay out of the log until the class rejects
another request, and are never logged if the controller stops first. Use the
metric for totals and alerts. Failed sign-ins have their own per-reason windows;
see [failed sign-ins](../how-to/oidc.md#failed-sign-ins).

## Manual scrubber diversion

All reads require authentication; manual mutations and preview require Admin.
The feature is disabled by default and needs the rustbgpd backend; every
supported rustbgpd (0.88.0 or later) has the guarded methods. Detector and
playbook requests cannot choose a scrubber target.

| Method and path | Meaning |
| --- | --- |
| `GET /v1/scrubbers` | Configured targets/revisions, readiness and arm/latch state. Returns `503` if the profile lock stays busy for three seconds. |
| `POST /v1/scrubbers/{profile}/arm` | Fresh readiness and completed withdrawal, with exact `revision` |
| `POST /v1/diversions/preview` | Read-only controller checks and exact match/target confirmation |
| `POST /v1/diversions` | Persist manual intent before guarded mutation; returns `202` |
| `GET /v1/diversions` | Outstanding intent, including pending withdrawals |
| `GET /v1/diversions/{id}` | Saved match/action/profile, revision and timestamped export observation |
| `POST /v1/diversions/{id}/withdraw` | Retain withdrawal until authorization expiry and confirmed local absence; required `reason` |

The list and detail show the creation `reason` to all readers, like manual
mitigations. Below Operator, `actor` is empty and both `withdrawal_actor` and
`withdrawal_reason` are null for a manual withdrawal. A controller withdrawal
has no requester and keeps its automatic reason. Shared `diversion_updated`
frames use the Viewer rules. The dashboard refreshes the list with the
session's own permissions.

Creation takes `profile`, `scope` (a complete host FlowSpec match), bounded
`ttl_seconds`, `reason` and the exact `confirmation` returned by preview.
Arbitrary targets, owners and health URLs are rejected. `scope.dst_ports` needs
protocol 6, 17 or none: preview and creation, also on the VPN routes, refuse it
beside any other protocol with `400`, because only TCP and UDP have ports.
Profiles configure either
IP targets or one `redirect_route_target`. Saved `rule.target` remains the IP
string for existing IP-target rules; VRF redirects omit it and return
`rule.redirect_route_target` instead. The action RT is distinct from
`rule.route_targets`, the VPN import scope attributes. Preview confirmation and
audit retain the selected action target. A live/pending diversion
excludes every other mitigation affecting its victim. Dry-run creates a
simulation without any speaker mutation. `active` establishes exact local
read-back; per-peer export and router forwarding remain distinct evidence.
`export_observation` keeps `observed_at` while rechecks find the same peers. A
failed or timed-out read sets `error` and keeps the earlier peers as historical
evidence; an empty `peers` with no `error` is a successful empty observation.

Every error response from `POST /v1/diversions/{id}/withdraw` carries
`withdrawal` using the [mitigation withdrawal](#withdraw-mitigation)
vocabulary:

| Value | Meaning |
|---|---|
| `not_saved` | The request was refused before any durable withdrawal write. It saved no diversion withdrawal and sent no delete. This includes validation, authentication, authorization (`403`), rate limiting (`429`), unknown ID, wrong POP, standby, storage failures before the first save (`503` `storage_unavailable`; stored-data decode failures keep `500` `internal_error`), and the fence or scrubber-state failures that happen before the first save. It applies to this attempt only: it does not prove that no earlier withdrawal exists. |
| `unknown` | The initial withdrawal save's COMMIT reply was lost (`503` `withdrawal_unknown`), or its COMMIT reply was lost while the controller also lost its fence (`503` `fence_lost`). Storage failures before COMMIT are never `unknown`. Check the diversion and audit before retrying. |
| `pending` | Withdrawal intent was saved and completion is unconfirmed. The controller reconciles the saved withdrawal and retains the diversion until exact absence is confirmed. Refresh before retrying; never create the same diversion again. |

`fence_lost` can occur before COMMIT (`not_saved`), when the COMMIT reply was
lost (`unknown`), or after a committed save (`pending`).
`conflict_scrubber_state` can occur before the save (`not_saved`) or after it
(`pending`). Read `withdrawal`, not the code alone.
Trust `not_saved` only for a code and status in the
[mitigation refusal set](../../frontend/lib/withdrawal-not-saved.json)
or `conflict_scrubber_state` at `409`. `validation_failed` covers any `4xx`;
`internal_error` confirms a refusal only at `500`. Treat other pairs as unknown.
The response also carries `code` and `error`; a `429` includes
`retry_after_seconds`.

A profile with a [return leg](../how-to/scrubber-diversion.md#add-a-symmetric-return-leg)
derives a second rule for TCP requests; `CreateDiversion` is unchanged. A
diversion with a return leg adds two optional fields; when both are absent, the
diversion has none:

| Field | Meaning |
| --- | --- |
| `return_rule` | The immutable return leg: `nlri` with `dst_prefix` `""` (no destination component), the victim as `src_prefix`, `protocol` 6, the inbound `dst_ports` as `src_ports` and an optional SYN+ACK `tcp_flags`; the inbound `target`, `owner` and `revision`; and `export_community` |
| `return_export_observation` | The return leg's export evidence, with the same rules as `export_observation`; absent until first read |

`profile.return_leg` in the saved snapshot, and `return_leg` in each
`GET /v1/scrubbers` `configuration` entry, hold the frozen `router_peers`,
`policy_binding`, `export_community` and optional `tcp_flags`. `active` means
one read-back confirmed both legs. Preview and `confirmation` cover both legs:
`; return leg destination any {match} -> {target} community {community} peers
[...]` follows the inbound text. A profile with a return leg refuses a request
without `protocol`, or a TCP request with `src_prefix`, with `400`. A pair is
also refused with `409` while any live or pending rule has a source containing
its victim, and such a mitigation or diversion is refused while the pair is
outstanding. Audit details add `return_match` and `export_community`.

Arm, create and withdraw each allow five seconds for database reads and
write preparation after acquiring the lifecycle lock. The last second is
reserved for the arm audit, speaker results or a latch. Speaker calls and
commits can take the request beyond five seconds. A database timeout on arm or
create returns `500` with `scrubber operation could not be confirmed`. An
earlier write may already have committed. Check the profile, diversions and
audit before retrying. An unconfirmed arm audit leaves the profile unarmed. On
withdraw, a timeout before the withdrawal is saved returns `503`
`storage_unavailable` with `"withdrawal": "not_saved"`, and a timeout after it
is saved returns `500` with `"withdrawal": "pending"`.

Withdrawal requires a JSON body `{"reason": "..."}` with non-whitespace text of
at most 1,024 UTF-8 bytes without NUL, sent with `Content-Type: application/json`.
A blank or overlong reason returns `400` with a JSON error and an omitted reason
(`{}`) `422`; a NUL reason returns `400 validation_failed` naming `reason`. A request with no body and no JSON content type returns `415`, and an
empty body with that content type `400`; both return JSON errors in the
withdrawal route's documented shape. The first withdrawal reason and requester are immutable; a
later request, or a controller latch that already recorded a reason, keeps
them. A later request still needs a valid reason, which is not recorded.

| Status | Meaning |
| --- | --- |
| `400` | `invalid_reason` for a blank or overlong withdrawal reason; `validation_failed` for an invalid host, match, lifetime or reason, an unowned destination, or a confirmation that does not match preview |
| `401` | Missing or invalid credentials, on every endpoint above |
| `403` | Arm, preview, create or withdraw without the Admin role |
| `404` | Unknown profile, or unknown diversion in this POP |
| `409` | `conflict_scrubber_state` or another specific conflict such as `conflict_wrong_pop`: scrubbers disabled, profile not ready and armed, stale readiness, revision changed, victim held by other intent, or a diversion from another POP |
| `422` | Guardrail or quota rejection, or a malformed body, including an arbitrary `target` or `owner` |
| `503` | `standby`, `fence_lost` when the controller lost its fence during the request, `storage_unavailable` when the database could not complete it, or `withdrawal_unknown` when a withdrawal's COMMIT reply was lost |
| `500` | `mutation_outcome_unknown` for unconfirmed arm, create or withdraw outcomes; `internal_error` on stored-data failures, known refusals and reads |

See the [workflow and payloads](../how-to/scrubber-diversion.md).

## VPN FlowSpec admission

`POST /v1/vpn/mitigations/preview` and `/v1/vpn/mitigations` accept
`{"scope":"TRANSIT","rule":{...}}`, with the existing manual FlowSpec fields
inside `rule`. VPN-only endpoints fail on older controllers; clients never
retry globally. Requests reject unknown fields. Mitigation responses add optional
`vpn_scope` containing `name`, `identity: {family, rd}` and `route_targets`.
The wire match's optional `scope` holds identity only; RTs remain attributes.

`POST /v1/vpn/source-rules/preview` and `/v1/vpn/source-rules` accept `scope`,
`src_prefix`, `protocol`, `action`, optional `rate_bps`, explicit `ttl_seconds`
and `reason`, plus optional `icmp_type` and `icmp_code` under the
[ICMP match rules](#icmp-type-and-code-matches); creation also requires the
Administrator role and
`confirm_destination_any: true`. Destination
fields are refused. A preview acknowledges `destination: "any"` and `vpn_scope`.
Source-only supports discard/police with the configured source safeguards,
short TTL and quota; it never creates a global rule. A creation those
safeguards refuse with `400` (scope not opted in, wrong address family, own or
infrastructure address space, too broad a source, TTL) increments
`prefixd_guardrail_rejections_total` with `reason` `InvalidSourceOnly`. VPN
destination and source-only creation use the same five-second lifecycle
database budget, `500` storage behavior and `503` `creation_unknown` as
[Create Mitigation](#create-mitigation). Preview is available to Operators;
creation requires Administrator. See the
[VPN procedure](../how-to/vpn-flowspec.md) for complete examples and boundaries.

Authenticated `speaker.vpn_families` health entries report `family`, a
`supported`, `unsupported` or `error` result, and `observed_at`, when the
controller checked local support for that configured family. This is not a
daemon health check. If the speaker cannot accept a VPN announcement after
admission, creation reports `"announcement_outcome": "unconfirmed"` and
retains the intent. Raw local inventory rules carry optional NLRI `scope` and rule
`route_targets`; these are local intent evidence, not router installation.

Guarded VPN preview and creation use `POST /v1/vpn/diversions/preview` and
`/v1/vpn/diversions`, accepting `{"scope":"TRANSIT","diversion":{...}}`.
The inner request is the existing diversion request. The outer scope must be a
configured VPN scope and match the selected profile; nested identity mismatch
fails before mutation. Existing admin authorization, confirmation and guarded
lifecycle rules apply. Legacy endpoints remain for global clients.

### VPN DSCP marking

For `POST /v1/vpn/mitigations[/preview]`, a destination-based `rule` may use
`"action": "mark"` and a required integer `"dscp": 0` through `63`.
`rate_bps` is refused for marking; `dscp` is refused for other actions. DSCP
appears in the preview action and mitigation response and is persisted with
immutable intent. A mark requires an explicit named VPN scope and a destination
component. Source-only and global marking remain refused. Marking rules use
ordinary TTL expiry and withdrawal; the lifetime-extension endpoint refuses
marking before mutation. Automatic policy cannot create or extend marking.

A scoped preview establishes controller admission and speaker encoding
capability, not receiver installation or packet marking. Use pilot receipts
for platform/release-specific enforcement claims.
