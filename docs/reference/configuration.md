# Configuration Reference

prefixd uses three YAML configuration files in the config directory.

---

Configuration uses YAML 1.2 booleans (`true` and `false`); values such as `off`
are not booleans. Duplicate mapping keys and multiple documents are rejected. This also rejects
duplicate map entries that the previous parser could silently replace.
Anchors and aliases are accepted, but `<<` merge keys remain ordinary keys and
never override typed configuration. File includes and variable interpolation are
not enabled. Parse errors omit source snippets to protect nearby credentials.

## prefixd.yaml

Main daemon configuration.

### Basic Settings

```yaml
# Point of presence identifier (for multi-POP deployments), at most 255 UTF-8 bytes
pop: iad1

# Operation mode
mode: enforced  # enforced (announce FlowSpec) or dry-run (log only)
```

prefixd reads `mode` at startup only; config reload doesn't change it. Each
mitigation records the mode that admitted it, and a dry-run mitigation is never
announced, even after a switch to `enforced`. Enforced startup refuses to run
while unexpired dry-run mitigations exist for the POP until
`prefixd --retire-dry-run-intent` retires them locally. See
[mitigation origin mode](../how-to/upgrading.md#mitigation-origin-mode).

### HTTP Server

With `http.listen: "127.0.0.1:0"`, the operating system assigns a port.
The HTTP or HTTPS startup log reports the bound address in `listen`.

```yaml
http:
  # API listen address
  listen: "0.0.0.0:8080"
  
  # Optional CORS origin when not fronted by nginx
  cors_origin: "http://localhost:3000"

  # Session cookie Secure attribute; set false only for plain-HTTP browser access
  secure_cookies: true
```

`http.secure_cookies` sets the session cookie's `Secure` attribute. When omitted,
it is `true` unless `auth.mode` is `none` and native `http.tls` is absent, so
sessions behind a TLS-terminating proxy stay Secure. Set it to `false` only when
browsers reach prefixd over plain HTTP, as the shipped Compose quickstart does.
See [Secure session cookies](../how-to/upgrading.md#secure-session-cookies).

#### Connection timeouts

The listener sets fixed limits on how long a client may take to send a request.
They are the same for plain HTTP, HTTPS and mTLS, and have no settings. A client
that misses the TLS handshake, first request or HTTP/1 request head limit is
disconnected without a response. A request body that misses its limit gets a
`408` response instead; over HTTP/1 the connection then closes, and over HTTP/2
only that request ends.

| Limit | Value | Starts | Ends |
| --- | --- | --- | --- |
| TLS handshake | 10 seconds | When the connection is accepted (HTTPS and mTLS) | When the handshake completes |
| First request | 10 seconds | When the handshake completes, or when a plain HTTP connection is accepted | When the first request head, HTTP/1 or HTTP/2, is complete |
| HTTP/1 request head | 120 seconds | When the connection is ready for a request: after the previous response, or after the first bytes of a new connection | When that request head is complete |
| Request body | 30 seconds | When the controller first reads the body | See [request body timeout](api.md#request-body-timeout) |

A connection that never sends a request is closed within 20 seconds over TLS,
or 10 seconds over plain HTTP. Detectors, `prefixdctl` and browsers send their
request as soon as the connection opens, so 10 seconds leaves a slow link plenty
of time. The first request and HTTP/1 request head limits stop once a request
head has arrived, so they do not cut off a slow handler.

hyper has no separate HTTP/1 idle limit. It starts the request head limit when
a response ends, so the listener also closes an HTTP/1 keep-alive connection
that idles 120 seconds between requests. That is longer than common client
connection pools keep an idle connection: Go's `net/http` and reqwest close one
after 90 seconds, and an nginx upstream `keepalive_timeout` defaults to 60
seconds. Those clients close the connection first and are unaffected. A client
whose pool keeps idle connections without a limit, such as a Python
`requests.Session`, can send a request just as the listener closes the
connection and get a connection error. Set a pool idle timeout under 120
seconds, or retry only where a resend is safe. A transport error does not show
whether the request committed; see
[retrying after a connection error](api.md#retrying-after-a-connection-error).

An HTTP/2 connection is limited only until its first request. After that, an
idle HTTP/2 connection stays open until the client closes it or shutdown starts,
because hyper has no HTTP/2 idle limit. A WebSocket, such as the dashboard feed,
is outside these limits once upgraded. A reverse proxy in front of prefixd
applies its own limits.

### Authentication

```yaml
http:
  auth:
    # Mode: credentials, mtls or none
    mode: credentials
```

| Mode | Dashboard | API/CLI | Notes |
|------|-----------|---------|-------|
| `credentials` | Session login | API tokens or a session cookie | Recommended |
| `mtls` | Unavailable | Client certificates | Every verified API client is Admin; tokens are not consulted |
| `none` | Anonymous; login returns 403 | No auth | Development only |

In `none` mode, requests have anonymous administrator permissions and every
credential, API tokens included, is ignored. Named sessions
are ignored before request tracing, `/v1/auth/me` returns 401, and WebSocket
connections use the anonymous identity. The dashboard hides named preferences and
sign-out controls. `/v1/auth/logout` still deletes a retained session and clears
its cookie. Credential sessions are unchanged.

`mtls` is for direct API clients. The dashboard server opens a separate
connection to prefixd, so the browser's certificate does not reach prefixd.
Use `credentials` for the dashboard. Sign-out ends a session, not certificate
access.

> **Warning:** Never configure the dashboard server with its own client
> certificate. That would give every dashboard visitor Admin access to the API.

Credentials authentication uses PostgreSQL operator accounts, Argon2 password
verification and PostgreSQL-backed browser sessions, plus named API tokens for
detectors and automation. Session cookie attributes are set by
[`http.secure_cookies`](#http-server). Tokens are created with
`prefixdctl tokens create` or `POST /v1/tokens` from an Admin session; see
[API tokens](api.md#api-tokens). There is no shared token: the `bearer` mode and
`http.auth.bearer_token_env` were removed in 0.28.0, and a configuration that
sets either is refused at startup, on reload and by `prefixd --check` (see
[Removed keys](#removed-keys) and
[Source-bound ingest tokens](../how-to/upgrading.md#source-bound-ingest-tokens)).

#### Directory sign-in

`http.auth.oidc` is optional. It adds dashboard sign-in through one OpenID
Connect issuer. [The setup guide](../how-to/oidc.md) covers issuers, sessions
and removing access.

```yaml
http:
  auth:
    mode: credentials
    oidc:
      issuer: https://sso.example.org/realms/network
      client_id: prefixd
      client_secret_env: PREFIXD_OIDC_SECRET
      redirect_uri: https://prefixd.example.org/api/prefixd/v1/auth/oidc/callback
      extra_scopes: []
      role_claim: groups
      role_mappings:
        /netops/on-call: operator
      max_session_seconds: 28800
```

| Key | Default | Rule |
| --- | --- | --- |
| `issuer` | required | HTTPS URL of at most 1024 bytes that matches the issuer's `iss` exactly |
| `client_id` | required | Not empty |
| `client_secret_env` | required | Name of the environment variable that holds the client secret: letters, digits and underscores |
| `redirect_uri` | required | The HTTPS callback URL registered with the issuer. Its path must end exactly in `/v1/auth/oidc/callback`, with no trailing slash; a prefix before it is allowed |
| `extra_scopes` | `[]` | Requested along with `openid` and `profile` |
| `role_claim` | required | Top-level ID token claim that holds an array of strings |
| `role_mappings` | required | Exact, case-sensitive claim value to `viewer`, `operator` or `admin`; the highest match wins |
| `max_session_seconds` | `28800` | Session length from `300` (5 minutes) to `86400` (24 hours); activity does not extend it |

Both URLs must have no credentials, query or fragment. The block needs `mode:
credentials` and secure cookies. Startup and `prefixd --check` refuse an invalid
block, and a client secret that is missing, empty or not UTF-8. They name the key
and variable, never the value, and do not contact the issuer.

Restart prefixd to apply a change. **Changing or removing the block does not remove
access.** The controller then refuses sessions made under the old block, but keeps
them and their grants. If the old block is restored, the unexpired ones work again,
and other controllers that still use it keep accepting them. To end a person's
sessions, [delete their account](../how-to/oidc.md#remove-access). Changing only the
secret's value does not affect sessions.
`GET /v1/config/settings` does not return this block.

### TLS

```yaml
http:
  tls:
    # Server certificate
    cert_path: "/etc/prefixd/server.crt"
    key_path: "/etc/prefixd/server.key"
    
    # Client CA: required when auth.mode is mtls
    ca_path: "/etc/prefixd/ca.crt"
```

`http.auth.mode: mtls` requires native `http.tls` with nonempty `cert_path`,
`key_path` and `ca_path`. Omitted, empty or whitespace-only values fail
configuration loading before database, speaker or listener startup. The same
validation applies when constructing application state programmatically.

The native TLS listener verifies client certificates against `ca_path`; a trusted
client has Admin access to the API. A certificate is not a session for the
dashboard, WebSocket feed or identity management. TLS termination at a reverse proxy and
forwarded identity headers do not satisfy this mode. Use `credentials` mode
(sessions and API tokens) when the proxy connects to prefixd over plaintext. Other
authentication modes may use TLS without a client CA.

#### Native TLS policy

prefixd sets the native listener's TLS policy itself. It has no settings, and
library defaults do not change it:

- **TLS 1.3 only.** The handshake refuses TLS 1.2 and earlier clients.
- **Key exchange groups:** the X25519MLKEM768 and SecP256r1MLKEM768 hybrids,
  pure MLKEM1024, and secp384r1 (P-384) as the only classical group. The hybrids
  are recommended for every client. MLKEM1024 is offered for clients that
  follow the NSA's CNSA 2.0 profile.
- **Cipher suites:** all three TLS 1.3 suites, TLS_AES_256_GCM_SHA384,
  TLS_CHACHA20_POLY1305_SHA256 and the mandatory TLS_AES_128_GCM_SHA256.
- **mTLS** uses the same policy and adds client certificate verification.
  `prefixd --check` builds the same TLS configuration that startup serves.

Every post-quantum group is a hybrid or pure ML-KEM, so key exchange stays
secure as long as ML-KEM holds. P-384 is the only classical group because it is
the curve the NSA's CNSA 1.0 suite approves for key exchange, and it gives
192-bit classical security. Plain X25519 and P-256 are not offered on their
own; they appear only inside the hybrids. The NSA's December 2026 post-quantum
advisory lists elliptic curves other than P-384 and P-521 among the algorithms
to inventory and replace; see
[Filippo Valsorda's write-up](https://words.filippo.io/nsa-advisory/), which
quotes it.

The listener uses the first group in the client's own preference list that it
supports. Clients that offer a listed post-quantum group first, such as OpenSSL
3.5 and later, negotiate it. Other TLS 1.3 clients use P-384; a client whose
first key share is X25519 needs one extra round trip (a HelloRetryRequest)
before it does. Clients that offer neither ML-KEM nor P-384, such as one limited
to X25519 and P-256, cannot connect.

Use a P-384 ECDSA or RSA-3072 key for the listener certificate, the mTLS CA and
client certificates; those are the sizes CNSA 1.0 uses. Avoid P-256
certificates, although prefixd does not refuse them. Chrome stops trusting
P-256 CA keys in public certificate chains on 2027-03-15; see the
[Chrome Root Program announcement](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o).

Each handshake is logged at `debug` level under the target `prefixd::api::https`:
`TLS handshake complete` with `peer`, `tls_version` and `tls_kx_group`, or
`TLS handshake failed` with `peer` and `error`. A post-quantum handshake logs
`tls_version=TLSv1_3` and `tls_kx_group=X25519MLKEM768`, `secp256r1MLKEM768`
or `MLKEM1024`; a classical one logs `tls_kx_group=secp384r1`. To see them without other debug
output, set `RUST_LOG=info,prefixd::api::https=debug` for as long as you need
them. It also brings back the [library warnings](#observability) that are hidden
by default, so restore the previous value afterwards. A reverse proxy that
terminates TLS in front of prefixd applies its own policy; see
[HTTPS via nginx](../how-to/deployment.md#https-via-nginx-recommended-for-production).

#### Outbound connections

prefixd's own TLS clients have no settings either. Their policy depends on what
they connect to:

- **rustbgpd over `https://`: TLS 1.3 only.** The client offers the same
  groups and cipher suites as prefixd's HTTPS listener, X25519MLKEM768
  first. rustbgpd v0.88.0 offers X25519MLKEM768 and P-384 for gRPC TLS.
  A direct connection negotiates X25519MLKEM768. A classical-only
  TLS-terminating proxy must support P-384. The client sends key shares for
  both groups, so neither needs an extra round trip. A server or proxy that
  offers only TLS 1.2, or only X25519 and P-256, fails the handshake, and the
  controller does not
  start. The reason: this connection carries every route change, and both ends
  are software the operator deploys, so nothing needs the older protocol or the
  weaker groups. The client verifies the server against `ca_cert_path` alone
  when it is set, and against the system CAs only when it is not; no
  configuration connects unverified. It checks the hostname and presents the
  client certificate; see [remote mTLS](speaker-backends.md#remote-mtls).
- **OIDC issuers, alert destinations and scrubber readiness: TLS 1.3 or 1.2.**
  These clients use the rustls defaults with aws-lc-rs. They offer TLS 1.3
  first, with X25519MLKEM768 as the first group, then X25519, P-256 and P-384.
  ML-KEM exists only in TLS 1.3, so a peer limited to TLS 1.2 gets classical
  key exchange (X25519, P-256 or P-384). The reason: these are identity
  providers, chat and paging services and scrubbing vendors that prefixd does
  not run, and refusing TLS 1.2 or the classical groups would stop sign-in,
  alerts or diversion readiness with no way to fix it from prefixd.
- **GoBGP: plaintext.** prefixd connects to GoBGP's gRPC API without TLS,
  because GoBGP's management listener is meant only for loopback in the
  controller's own namespace. Keep it there; see
  [GoBGP setup](../how-to/deployment.md#gobgp-4100-setup).

### Rate Limiting

```yaml
http:
  rate_limit:
    events_per_second: 100  # Sustained rate
    burst: 500              # Burst capacity (>= 1)
```

> **Note:** Rate limiting is always on; omitted keys use the defaults above. `http.rate_limit.burst` must be at least `1`; `burst: 0` is refused at startup and by `prefixd --check`. Each request class (`ingest`, `preview`, `signals`, `mutation`, `read`, `auth`) has its own bucket of this size per client address, so a detector flood cannot exhaust withdrawals or other operator requests. [Heartbeats](api.md#detector-heartbeat) have one fixed bucket for all clients. `GET /v1/health`, `GET /v1/ready` and `/metrics` are exempt. A rejected request gets `429 Too Many Requests` with `{"error":"rate_limited","retry_after_seconds":N}`. See [rate limiting](api.md#rate-limiting) for the class of each route.

The client is the TCP peer address. The default Compose stack doesn't publish
port 8080, so prefixd sees two clients: nginx, which carries detectors and CLI
traffic, and the dashboard container, which carries every browser session. All
detectors behind nginx share one `ingest` bucket, and all operators share one
bucket per class. Class isolation, not per-client keys, is what keeps a detector
flood or a login storm from returning 429 to withdrawals there. Size `burst` and
`events_per_second` for the combined detector load through nginx.

### BGP

```yaml
bgp:
  backend: rustbgpd
  rustbgpd:
    endpoint: "unix:///run/rustbgpd/grpc.sock"
  local_asn: 65010
  router_id: "10.10.0.10"
```

Set `bgp.backend` to `rustbgpd` or `gobgp`. Normal builds contain
both adapters; `--no-default-features` builds retain GoBGP without rustbgpd.
The internal `bgp.mode` field and settings API representation remain unchanged;
YAML also accepts `mode` as a field alias. Specify only one selector: duplicate
`backend`/`mode` fields and unknown values are rejected.

Always set `bgp.backend`. It is required whenever `bgp.gobgp_grpc` is set, so
an existing speaker is never switched silently:

| `bgp.gobgp_grpc` | `bgp.rustbgpd` | Resolved backend when `bgp.backend` is unset |
| --- | --- | --- |
| set | any | startup error: `bgp.backend is required when bgp.gobgp_grpc is set; add bgp.backend: gobgp to keep the GoBGP speaker` |
| empty or absent | any | `rustbgpd` |

v0.19.1 defaulted to GoBGP and 0.20.0 resolved a file with only
`bgp.gobgp_grpc` to GoBGP with a warning. Add `bgp.backend: gobgp` to keep that
speaker.

```yaml
bgp:
  backend: gobgp
  gobgp_grpc: "127.0.0.1:50051"
  local_asn: 65010
  router_id: "10.10.0.10"
```

rustbgpd uses owner-only UDS locally, or verified HTTPS with bearer credentials
and/or a client certificate for remote access. See the complete
[transport examples](speaker-backends.md#rustbgpd-configuration). HTTP is limited
to literal loopback addresses. The listener identity needs the `operator` role;
prefixd's ASN, router ID and neighbor fields do not configure rustbgpd's sessions.

`bgp.rustbgpd.ca_cert_path` names a PEM file of CA certificates for an
`https://` endpoint. When it is set, those certificates are the only CAs that
can vouch for the speaker, and the system CA store is not loaded. When it is
unset, the system CA store is used. The file is read at startup; a replaced
file takes effect when the controller restarts. See
[remote mTLS](speaker-backends.md#remote-mtls).

Existing YAML may omit the client identity fields. Rust callers constructing
`RustBgpdConfig` literals must add the optional fields, including
`leased_flowspec`, or use `..Default::default()` for omitted options.

Speaker mutation budgets are fixed and have no configuration key. Admission,
manual creation, withdrawal, unban and safelist additions get one attempt of
up to three seconds per mutation. For a detector ban, all FlowSpec adds also
share a six-second window. Each background add or delete gets 30 seconds
across up to three attempts, including backoff. See the
[interactive speaker deadline](speaker-backends.md#interactive-speaker-deadline).

#### Leased FlowSpec

```yaml
bgp:
  backend: rustbgpd
  rustbgpd:
    endpoint: "unix:///run/rustbgpd/grpc.sock"
    # Off by default; on in the shipped configs/prefixd.yaml. Every supported
    # rustbgpd (0.88.0 or later) has the lease.
    leased_flowspec: true
```

With `bgp.rustbgpd.leased_flowspec: true`, new enforced FlowSpec rules are
added with `AddLeasedFlowSpec` under the controller's injection owner
([ADR 027](../adr/027-blackhole-mitigations.md#amendment-leased-flowspec)). If
prefixd stops while rustbgpd keeps running, rustbgpd removes them within one
lease instead of keeping them until prefixd returns. They share the owner,
`blackhole.lease_seconds`, the renewal task and the generation with
[leased blackholes](#leased-blackholes), because any leased add moves the
owner's whole deadline. `blackhole.leased` is not required.

The code default is `false`. The shipped `configs/prefixd.yaml`, which the
rustbgpd Compose profile mounts, sets it to `true`, so a controller outage
longer than one lease removes active FlowSpec mitigations from rustbgpd while
the database still desires them. When prefixd returns, startup re-adds the
rules that are still active. Set `false` to keep rules announced through a
controller outage.

Startup refuses `false` while leased FlowSpec rules are active or awaiting
withdrawal. A refused controller renews nothing, and Compose's
`restart: unless-stopped` only repeats the refusal, so rustbgpd withdraws
those rules within one lease while the database still desires them. Set the
key back to `true` to recover. To turn the lease off:

1. Withdraw, or let expire, every FlowSpec mitigation added under the lease.
   This query must return no rows:

   ```sql
   SELECT mitigation_id FROM mitigations
   WHERE status IN ('active', 'escalated')
     AND action_type <> 'blackhole'
     AND action_params_json::jsonb ->> 'injection_owner' <> '';
   ```

2. Confirm that no leased withdrawal is pending. This query must return no
   rows:

   ```sql
   SELECT operation_id FROM withdrawal_requests
   WHERE completed_at IS NULL AND rule_json::jsonb ->> 'owner' <> '';
   ```

3. Set `leased_flowspec: false` and restart prefixd.

- **Startup.** Refused if the controller cannot list the owner's leases
  or when the speaker holds live FlowSpec rules under this owner that the
  database neither desires nor is withdrawing. When the first ledger read
  cannot explain an owned rule, startup re-reads the active rows and then the
  pending withdrawals once before refusing, so a rule committed by another
  controller is accepted if it is committed by the time of the re-read. The
  fresh ledger must pass the same lease-setting checks, and a failed re-read
  refuses startup. rustbgpd caps one injection owner at 16,384 keys, unicast and
  FlowSpec together (rustbgpd ADR-0141 §7), so startup also refuses when
  `quotas.max_active_per_pop` (for leased FlowSpec) plus
  `blackhole.max_active_per_pop` (for leased blackholes) exceeds 16,384, and
  when a pending withdrawal's recorded rule cannot be read, since its owner
  is then unknown.
- **No fallback.** A failed leased add leaves the rule unconfirmed and is
  retried only as a leased add, never as `AddFlowSpec`. If another owner, or
  no owner, holds the rule's match, the rule gets `409`, the new row is
  withdrawn locally with the audit reason `untracked local route at
  admission`, and nothing is deleted.
- **Recorded owner.** Each rule keeps the owner it was added under; repair and
  deletion use it and never override another owner. A rule added unleased
  stays unleased until it is withdrawn or expires. Startup refuses
  `leased_flowspec: false` while leased FlowSpec rules are active or awaiting
  withdrawal.
- **Lost lease.** A refused renewal, a changed lease generation or a speaker
  restart re-adds every active leased FlowSpec rule and leased blackhole at
  once. Lease expiry is never recorded as a withdrawal.
- **Database outages.** Renewal is unfenced and needs no database, but it is
  bounded by leased TTLs: it continues until one margin after the latest
  `expires_at` among the rows this owner holds, then stops and rustbgpd
  removes the rules within one more lease. Leased FlowSpec and leased
  blackholes share the owner-wide bound, so a short rule can outlive its own
  TTL while a longer leased rule keeps the lease live. See
  [leased blackholes](#leased-blackholes) and
  [ADR 003](../adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls).
- **Unknown rules.** Another owner's rule at a desired match is reported in
  `prefixd_unknown_local_routes{kind="flowspec"}` as a repair error and never
  touched.

Speaker selection and credentials are startup configuration, not hot-reloaded.
The settings API retains the existing `bgp.mode` representation and omits
speaker endpoints and credential details. Switching an existing target requires
the [ownership upgrade procedure](../how-to/upgrading.md#speaker-ownership-upgrade).

### Storage

```yaml
storage:
  # PostgreSQL connection string
  connection_string: "postgres://prefixd:password@postgres:5432/prefixd"
```

`DATABASE_URL` overrides `storage.connection_string`. With `DATABASE_URL` set,
`storage` is optional. Startup requires one of the two. Pool sizes are fixed.

#### PostgreSQL connection budget

Allow **15 connections per active controller**: 10 in the main pool, 2 for
[audit searches](api.md#list-audit-entries) (`prefixd-audit`), 2 for
observations and attack rates (`prefixd-observe`), and 1 dedicated
[fence session](../how-to/deployment.md#controller-fence-connection).
The two smaller pools open on demand. Authentication and unfiltered audit
pages use the main pool.

Reserve the same capacity for each standby. Its pools can use 14 connections
between fence attempts. Each attempt opens a separate session and closes it
if another controller holds the lock. Promotion keeps that session. Connect
directly or through a session-mode pooler; transaction pooling breaks the lock.
Leave room for other clients and maintenance.

### Guardrails

```yaml
guardrails:
  # Require TTL on all mitigations
  require_ttl: true
  
  # IPv4 prefix length (32 = /32 only)
  dst_prefix_minlen: 32
  dst_prefix_maxlen: 32
  
  # IPv6 prefix length (128 = /128 only)
  dst_prefix_minlen_v6: 128
  dst_prefix_maxlen_v6: 128
  
  # Max ports in each port list of a rule (FRR accepts at most 5)
  max_ports: 5
  
  # Optional total FlowSpec lifetime from original creation; unset means no total cap
  # max_lifetime_seconds: 7200
  
  # FlowSpec match opt-ins (default false)
  allow_fragment_match: false
  allow_icmp_type_code_match: false
  allow_packet_length_match: false
  allow_src_prefix_match: false
  allow_tcp_flags_match: false

  # Detector prefix events (ADR 033). Both are required.
  allow_detector_prefix: false
  detector_prefix_sources: []
```

The destination bounds default to host-only: IPv4 `/32`, IPv6 `/128`. To
admit manual subnet FlowSpec rules, deliberately lower `dst_prefix_minlen`
(for example to 22 for IPv4 `/22` through `/32`) or `dst_prefix_minlen_v6`
(for example to 48 for IPv6 `/48` through `/128`). Keep the corresponding
maximum at the narrowest prefix you want to permit. These are existing bounds;
there is no separate subnet switch. Detector prefix events also require
`allow_detector_prefix: true` and an exact `detector_prefix_sources` entry;
RTBH stays host-only.

Prefix bounds gate new admissions. Tightening them on restart does not withdraw
or change previously admitted CIDRs; reconciliation retains their saved scope,
subject to fresh inventory ownership and safelist checks. Withdraw broad rules
and drain their pending withdrawals before tightening bounds or returning the
deployment to host-only operation.

A manual or detector CIDR must be network-aligned and entirely contained in one
configured customer prefix with no conflicting ownership. Services are not
inferred from the network's first address. Any safelist overlap, including a
protected host inside the destination, refuses it. Fresh safety checks also
prevent unsafe repair, and a new safelist entry withdraws the whole affected
owned rule through the durable withdrawal path. See [destination CIDRs](api.md#destination-cidrs),
[detector prefix events](api.md#detector-prefix-events) and the
[manual recipe](../cookbook/manual-mitigation.md#subnet-destination).
A single rule's policing rate covers the matching flow across its destination.
Quotas count each rule separately, including each destination-port chunk; a CIDR
rule still counts one rule regardless of its address count.

`max_ports` applies to the destination-port list and the source-port list
separately: a rule with five of each passes the default. Repeated ports count
once in each list. A manual request over the cap returns `422`; a static
playbook source-port list over the cap is refused at startup, reload or
playbook edit, never truncated. For a detector ban whose selected action step
has destination ports, the service's `allowed_ports` filters first and eligible
ports split into chunks of at most `max_ports`; see [destination ports and
splitting](api.md#destination-ports-and-splitting). A `max_ports` of `0`
refuses a nonempty destination list. A detector's `from_event` source ports
keep their existing rule splitting and library groups, so the 20-port library
becomes four source-port rules at the default; fragment rules are never split.

The default is 5 because FRR 10.7.1 accepts at most five values in one FlowSpec
component: a rule with more makes it send NOTIFICATION 3/9 and reset the
session, dropping every route on it (see the
[FRR amplification receipt](qualification/amplification-frr-2026-10-19.md)).
Raising `max_ports` is the operator's call, per router: do it only when every
router that receives the rules is known to accept longer lists. The rustbgpd
encoder emits at most 8 ports per list, so with `bgp.backend: rustbgpd` a
`max_ports` above 8 fails configuration load at startup, naming both values,
rather than saving rules the encoder could never announce. GoBGP has no
per-list cap, so its `max_ports` is not limited.

Rules with a non-first fragment match (`fragment`) are refused unless
`allow_fragment_match` is `true`, and rules with a packet-length match
(`packet_length`) are refused unless `allow_packet_length_match` is `true`.
Discarding fragments drops legitimate traffic such as large EDNS0 DNS
responses and UDP-encapsulated VPNs, so prefer `police` for fragments.
Source-port matches need no flag. Every rule with a source-port, fragment or
packet-length match must also meet the
[ADR 028](../adr/028-amplification-matches.md#1-components) rule invariants:
UDP only, a destination within the configured prefix bounds, no source ports together
with `fragment`, `packet_length` only with source ports, and a lower bound above
the IP and UDP headers (28 bytes for IPv4, 48 for IPv6). These checks run before
anything is saved, in `dry-run` and `enforced` modes alike. Refusals return
`422` and increment `prefixd_guardrail_rejections_total` with
`reason="FragmentMatchNotAllowed"`, `"PacketLengthMatchNotAllowed"`,
`"InvalidMatch"` or `"TooManySourcePorts"`. Rules without these components
are checked as before. `udp_amplification` playbook
[rules](#multi-rule-steps-udp-amplification) and the manual
[`POST /v1/mitigations`](api.md#amplification-matches) API create these
matches, with the same checks. A playbook rule that needs a flag left `false`, a static
source-port list over `max_ports`, or a component the selected speaker cannot
encode fails startup, reload and playbook edits, in both modes.

`allow_src_prefix_match` enables an optional same-family `src_prefix` CIDR on
manual discard, police and VPN mark rules. It defaults to `false`; a request carrying a
source prefix then returns `422` before persistence or speaker RPC, including
in dry run. Disabling the flag prevents new admissions; withdraw existing rules
explicitly. This flag previously had no effect. Source prefixes do not require
UDP; source-port, fragment and packet-length combinations still do. Host bits
are cleared, IPv6 offsets are always zero, and an explicit `/0` matches all
sources. Manual destination CIDRs follow the whole-prefix admission above. Detectors and playbooks do not
select source prefixes: source addresses may be spoofed, so operators must
choose the scope from their own evidence. See [source matches](api.md#source-prefix-matches)
and the [downgrade procedure](../how-to/upgrading.md#source-prefix-matches-and-downgrade).

`allow_detector_prefix` admits a canonical detector event destination that is
not a host. It defaults to `false`; `detector_prefix_sources` must also list
the exact event `source` label, and an empty list refuses every prefix event.
`detector_prefix_sources` is authorization: the event's `source` is the one
its credential is bound to ([source binding](api.md#source-binding)), so only
an ingest token bound to a listed source, an HMAC webhook adapter of that name
or an Admin can send a prefix event. List `fastnetmon-hostgroup` for
FastNetMon hostgroup events rather than `fastnetmon`, so the host token keeps
no prefix authority. Entries must match `^[a-z0-9][a-z0-9_-]{0,63}$`, the
token source pattern, or the configuration is refused at load. An HMAC
adapter named here must map `fields.source_id`. The destination still passes the same prefix bounds, whole-prefix ownership and
safelist checks as a manual CIDR. A prefix event selects only a
`scope: prefix` playbook; a prefix discard needs a destination port, while a
`udp_flood` prefix police step may match protocol only and a
`udp_amplification` prefix playbook polices reflector source ports. Detector events cannot
select a source prefix, VPN scope or action target; `bgp.default_scope` still
applies. A customer prefix sub-allocated inside another customer's configured
aggregate has conflicting ownership and cannot be prefix-mitigated. Startup,
playbook reload and `PUT /v1/config/playbooks` log a warning when a
`scope: prefix` playbook is loaded while
`allow_detector_prefix` is false or the destination bounds admit hosts only.
See [detector prefix events](api.md#detector-prefix-events) and
[ADR 033](../adr/033-detector-prefix-mitigations.md).

`allow_tcp_flags_match` enables an optional `tcp_flags` match on manual
discard, police and VPN mark TCP rules. It defaults to `false`; a request
carrying TCP flags then returns `422` before persistence or speaker RPC,
including in dry run, and creation increments
`prefixd_guardrail_rejections_total{reason="TcpFlagsMatchNotAllowed"}`.
Disabling the flag prevents new admissions and refuses lifetime extension of
existing TCP flags rules with the same `422`. It does not remove them:
reconciliation keeps re-announcing each one until it expires or is withdrawn,
so withdraw them explicitly. This flag previously had no effect. The match
requires protocol 6 and at least one flag, and no flag may be both set and not
set; a violation returns `422` and counts as `reason="InvalidMatch"`.
Detectors and playbooks do not select TCP flags. See
[TCP flags matches](api.md#tcp-flags-matches) and the
[downgrade procedure](../how-to/upgrading.md#tcp-flags-matches-and-downgrade).

`allow_icmp_type_code_match` enables optional exact `icmp_type` and `icmp_code`
matches on manual discard, police, VPN mark and source-only rules. It defaults
to `false`; a request carrying either field then returns `422` before persistence
or speaker RPC, including in dry run, and creation increments
`prefixd_guardrail_rejections_total{reason="IcmpTypeCodeMatchNotAllowed"}`.
Disabling the flag prevents new admissions and refuses lifetime extension of
existing ICMP type/code rules with the same `422`. It does not remove them:
reconciliation keeps re-announcing each one until it expires or is withdrawn, so
withdraw them explicitly. Values are one exact byte from 0 through 255; `0` is a
value, not absence. `icmp_code` requires `icmp_type`, and either field requires
protocol `icmp` on IPv4 (protocol 1) or `icmpv6` on IPv6 (protocol 58). Neither
field may share a rule with `dst_ports`, `src_ports`, `tcp_flags`, `fragment` or
`packet_length`; `src_prefix` is allowed. Invariant failures return `422` and
count as `reason="InvalidMatch"`. Detectors and playbooks do not select ICMP type
or code. See [ICMP type and code matches](api.md#icmp-type-and-code-matches) and
the [downgrade procedure](../how-to/upgrading.md#icmp-type-and-code-matches-and-downgrade).

### Quotas

```yaml
quotas:
  # Max active FlowSpec rules per customer
  max_active_per_customer: 20
  
  # Max active FlowSpec rules per POP
  max_active_per_pop: 200
  
  # Max active FlowSpec rules globally
  max_active_global: 500

  # Separate active budget for detector-created prefix rules, per customer
  max_active_prefix_per_customer: 5
  
  # Max new mitigations created at this POP in any trailing 60 seconds
  max_new_per_minute: 30
  
  # Max active FlowSpec announcements per BGP peer
  max_announcements_per_peer: 100
```

FlowSpec admission checks customer, POP, then global quotas atomically in
PostgreSQL across controllers sharing the database. Only FlowSpec active and escalated
rows count, including active rows whose TTL has passed but whose lifecycle has not
yet completed. A mitigation without a customer skips the customer quota. Existing
owner extensions do not consume a new slot. Detector-created prefix rules also
consume the separate per-customer `max_active_prefix_per_customer` budget (must
be nonzero). Host rules and manual CIDRs neither check nor consume it. Admission has a fixed five-second
admission deadline covering connection acquisition through the insert, after preflight
checks. COMMIT runs outside the deadline, so a slow COMMIT is not reported as failure.
Failure returns an error before this request sends an announcement. A connection lost
while awaiting COMMIT can leave committed intent for later reconciliation to announce.
A controller holds its local lifecycle mutex during this
wait, so local lifecycle operations can wait behind admission. Other controllers'
withdrawals do not acquire the admission lock. The per-peer setting above is
separate from these admission limits.

The customer default is 20, one tenth of the POP budget of 200: a 20-port
amplification report with `max_ports: 5` needs four source-port rules and one
fragment rule, so a single victim must not consume the whole customer budget.
Explicit limits keep their configured values. Blackholes consume only their
own POP/global budgets below, because they use no FlowSpec filter capacity;
there is no per-customer blackhole quota. The creation-rate limit remains
shared by both route kinds.

For a multi-rule event, admission starts with the canonical chunk containing
the detector's highest-ranked source port, then fragment coverage, then the
remaining chunks by their highest-ranked member. The detector supplies
`top_src_ports` in descending share order; prefixd receives ranks, not share
values. Chunk contents stay numerically sorted, preserving existing identities.
Other static rules keep their relative playbook order. Partial responses and
`reject_rule` audit entries identify refused scopes and the exhausted quota;
`prefixd_event_rule_quota_rejections_total` groups them by quota, match kind
and action without per-victim metric labels. Its bounded quota, match-kind and
action combinations are exported at `0` from startup so the first refusal
fires the [quota alert](../how-to/grafana.md#operational-alerts).

The active controller also publishes `prefixd_quota_usage` and
`prefixd_quota_limit` with `quota_type` (`pop`, `global`, `blackhole_pop`,
`blackhole_global`) and `pop` (configured POP, empty for global quotas), plus
`prefixd_quota_read_ok` and `prefixd_quota_last_success_timestamp_seconds`.
These gauges come from one bounded read-only database transaction every 15
seconds, concurrently with the withdrawal observer and without taking the
lifecycle lock. Usage uses the same admission predicates: active and escalated
FlowSpec mitigations plus outstanding scrubber diversion rules, with a
return-leg pair counting two, and separate active blackhole rows. The gauges
are absent on standby and before the first successful read; a failed read sets
`prefixd_quota_read_ok` to `0` while retaining the last-good usage and
timestamp. The [quota alerts](../how-to/grafana.md#operational-alerts) require
a fresh successful read.

Each new rule in a [destination split](api.md#destination-ports-and-splitting)
counts separately. Extending a rule does not create another one.

The same admission transaction then enforces `max_new_per_minute` per POP,
under the admission lock and inside the deadline, before the insert. It counts
every mitigation created at the configured `pop` in the trailing 60
seconds, whatever its status now, so a withdrawn or expired mitigation still
counts until its creation leaves the window. Dry-run creations count the same
way. TTL extensions of an existing mitigation by repeat events are not new
creations and are never limited. Over the limit, the request returns `422` with
`new mitigation rate exceeded: 30 created at this POP in the last 60s
(max_new_per_minute=30)`, saves nothing, announces nothing and uses no quota
slot. The rejection increments
`prefixd_guardrail_rejections_total{reason="NewMitigationRateExceeded"}`. A
value of `0` admits no new mitigations, as `0` does for the active quotas. The
window uses the controller's clock, which also stamps each mitigation's creation
time.

### Timers

```yaml
timers:
  # Default TTL for mitigations
  default_ttl_seconds: 120
  
  # Inclusive FlowSpec TTL bounds for creation and extension
  min_ttl_seconds: 30
  max_ttl_seconds: 1800
  
  # Reconciliation loop interval (minimum: 1)
  reconciliation_interval_seconds: 30

  # Default detector-unban hold (ADR 036), restart-only; 0 is off
  unban_hold_seconds: 0

  # When an open attack closes without an end (ADR 045), restart-only
  open_attack_max_age_seconds:
    police: 21600
    discard: 3600
```

`open_attack_max_age_seconds` limits how long an [open attack](#open-attacks)
stays open without an end from its detector. Each value is from 3600 to 86400
seconds. An attack closes at the longer of the two, counted from the time the
controller received the ban. Each action's own age limits its rule's automatic
stop and the deadline at [ban admission](api.md#interrupted-ban-retries),
counted from the receipt time of the attack that holds it. Renewal never passes
that stop. `attack.ending` is due when at most 15 minutes remain to that stop and
at least half of the interval from the rule's start to that stop has passed; the
start is `created_at` unless renewal is blocked, then `updated_at`. Each complete
pass queues up to eight endings, earliest first. With the default ages a police
rule warns at 5:45 hours and ends with its attack at 6:00; a discard rule warns
at 45 minutes, ends at 1 hour, and its attack stays open to 6 hours. Lowering the
age does not shorten a rule already installed, but it moves the automatic stop
that renewal is held to, so a restart with a lower age can warn again at the new
stop.

`timers.min_ttl_seconds` and `timers.max_ttl_seconds` are inclusive bounds for
new FlowSpec rules and operator extensions. Automatic renewal checks the minimum
against the chosen playbook TTL, not against the time left to the automatic stop,
so the final automatic grant can be shorter than `min_ttl_seconds` when the stop
is closer. New rules and operator extensions still require the minimum.

`timers.reconciliation_interval_seconds` must be at least `1` (default `30`).
`0` is refused at startup, on reload and by `prefixd --check`.

`unban_hold_seconds` keeps a detector ban installed for at least that long
after the latest ban, as long as the rule itself lasts. An unban inside the hold
does not withdraw the rule; the controller lowers the mitigation's expiry to the
hold deadline and the existing TTL expiry withdraws it with the detector's
identity. An unban after the hold withdraws at once. The value is at or below
the FlowSpec TTL cap, `timers.max_ttl_seconds`. The hold is off by default.
Enable it only after a lab test shows that FlowSpec hides the attack from
the detector's sampling. A true operator extension of the rule raises its
expiry, clears the deferred unban and keeps the rule installed; an unchanged
extension leaves the deferral in place.

With a standby controller and leased rules, a database outage can delay a
deferred withdrawal. If the database goes down after an unban is deferred and
before the standby's next read (`reconciliation_interval_seconds`), the standby
renews the lease up to the rule's original TTL instead of the hold deadline. It
never uses a later bound for that rule. The
[usual lease margin](../adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)
applies after it.

A playbook may override the global value with `unban_hold_seconds`, including
`0` to turn the hold off for that playbook. The override must be at or below
the first step's `ttl_seconds` and, for a blackhole step,
`blackhole.max_ttl_seconds`. An inherited global value above a step TTL is
accepted and warned about; the hold then ends with the rule.

A hold can be longer than the step's `ttl_seconds`. It runs from the latest ban
and never ends later than the rule's current expiry. When
[automatic renewal for an open attack](#open-attacks) or an operator extension
moves the expiry, a later unban can use the rest of the hold; neither starts the
hold again. For example, with a 300-second hold and a 120-second step, a rule
renewed 60 and 120 seconds after its ban expires at 240 seconds. An unban at 130
seconds then keeps it until 240, and without a renewal the rule ends at 120. The
hold never adds time to a rule: the step TTL, attack age, rule lifetime and
blackhole limits still end it. A
[renewal while a larger playbook waits](#match-criteria) counts as a ban and
starts the hold again.

While the active controller runs, a one-second check withdraws rules for this
POP from the speaker whose expiry is at or before now. A long FlowSpec or
blackhole repair pass also runs that check between repair candidates, outside
the lifecycle mutex, so slow repairs do not hold expiry until the pass ends.
Orphan cleanup does not run the check, so its deletes can delay expiry by their
own mutation budget. Normally a rule is withdrawn from the speaker within about
two seconds of its expiry. The lifecycle mutex, database lock and statement
waits, and the speaker call or retry can still delay it; the gate can skip a
repair boundary, and a due rule is withdrawn by the expiry tick or a later
repair candidate. A failed read or delete stops further expiry checks for that
pass and pauses expiry ticks until the next normal pass; a failed save leaves
that row for the next pass. Standby does not check.

The active controller checks open-attack renewal independently of expiry and
reconciliation. It waits one second after each check, even on failure.
Selection has three seconds outside the lifecycle mutex. Only a nonempty
selection queues for the mutex. It warns once after ten seconds in the queue,
then keeps waiting. Once inside, renewal has 1.5 seconds to reread and commit
up to 500 rules in batches of 100. A slow call holding the mutex can still
delay renewal. A database row locked by another writer waits until a later
check; other rules can renew.
If the open-attack pass or renewal task stops unexpectedly, prefixd exits
with an error so the service manager can restart it.

`timers.quiet_period_after_withdraw_seconds` was removed in 0.30.0 and is
refused at load.

### Observability

```yaml
observability:
  # Log format: json or pretty
  log_format: json
  
  # Tracing filter: trace, debug, info, warn, error or per-target directives
  log_level: info
```

Only these logging settings are accepted in `observability`; unknown keys fail
configuration loading, and the [removed keys](#removed-keys) fail it with a
message naming them. Audit records are stored in PostgreSQL and available
through the dashboard or `GET /v1/audit`.

When `RUST_LOG` is unset or blank, a plain `log_level: info` or `warn` quiets
two kinds of library message:

- Routine PostgreSQL NOTICE messages, which are logged at `info`.
  PostgreSQL warnings and errors remain enabled.
- HTTP/2 and TLS warnings that a client can cause before it signs in, some of
  them without limit. They come from the targets `h2::proto::ping_pong`,
  `h2::proto::streams`, `rustls::check`, `rustls::common_state` and
  `rustls::msgs::handshake`. Their errors remain enabled. The TLS targets also
  log alerts from servers that prefixd connects to, so an alert that does not end
  the connection is hidden too. `debug` shows it.

At `info`, the result is this filter, which the shipped Compose file and systemd
unit also set as `RUST_LOG`:

```text
info,sqlx::postgres::notice=warn,h2::proto::ping_pong=error,h2::proto::streams=error,rustls::check=error,rustls::common_state=error,rustls::msgs::handshake=error
```

Any other `log_level` is used as written, including `debug`, `trace`, `error`,
`off` and per-target directives. A valid `RUST_LOG` replaces the whole configured
filter, and a blank or invalid one is ignored. A filter of your own that starts
from `info` or `warn` therefore brings the HTTP/2 and TLS warnings back. If
clients that you do not trust can connect to the native listener, start from the
filter above instead.

To keep PostgreSQL notices in the log, use the filter above with
`sqlx::postgres::notice=info`, as `RUST_LOG` or as `log_level`. To see why a TLS
client failed, enable `prefixd::api::https=debug` for a while; see
[native TLS policy](#native-tls-policy). A failed outbound connection, such as
the one to rustbgpd, is reported in prefixd's own error and does not depend on
these library warnings.

Two SQLx warnings can carry a database password, so the controller drops them
before any filter, under every `log_level` and `RUST_LOG` value:

- `Malformed line in pgpass file` (target `sqlx_postgres::options::pgpass`)
  logs the whole line. SQLx reads `.pgpass`, or the file `PGPASSFILE` names,
  when the database URL has no password.
- `ignoring unrecognized connect parameter` (target
  `sqlx_postgres::options::parse`) logs the parameter's value, such as the
  password in a mistyped `?passwd=...`.

Neither appears in the log, so check `.pgpass` syntax and database URL
parameters by hand. SQLx's other `.pgpass` messages, such as a file with loose
permissions, still log.

Prometheus scrapes unauthenticated `/metrics` on the same `http.listen` API
listener. There is no separate metrics listener. Keep that listener on a trusted
management network. Default Compose leaves it unpublished and blocks metrics
through both nginx and the dashboard proxy. See
[monitoring access](../how-to/deployment.md#monitoring).

### Safelist

```yaml
safelist:
  # Prefixes that should never be mitigated
  prefixes:
    - "10.0.0.0/8"       # RFC1918
    - "172.16.0.0/12"    # RFC1918
    - "192.168.0.0/16"   # RFC1918
```

Entries are host addresses or CIDRs. An IPv4-mapped IPv6 entry
(`::ffff:203.0.113.10/128`) is refused at load, naming the IPv4 form, because
victims are matched as IPv4 and it would never protect the host. An IPv6 prefix
length with a leading zero, such as `2001:db8::/032`, is refused too: PostgreSQL
cannot parse it as `inet`, and one stored entry with that spelling makes every
safelist overlap check fail. IPv4 lengths with a leading zero (`10.1.0.0/08`),
host bits and uppercase IPv6 addresses remain accepted and are stored as typed.

### Correlation

Startup, reload and `prefixd --check` use `correlation.yaml` when present.
They still check the fields of inline `correlation` in `prefixd.yaml`, but
only the active adapters need their secrets in the environment. Only an
absent `correlation.yaml` selects inline settings. A dangling symlink,
unreadable file or invalid configuration stops loading.
The authenticated correlation editor saves to this standalone file, so saved
changes also survive a daemon restart.

The dashboard's playbook, alerting and correlation editors save against the
version they opened. **Save** or **Apply** first opens one review dialog showing
the configuration that will be sent against the version the draft started from.
Above the diff it names the changes that matter: playbooks that start or stop
enforcing, change action, appear, disappear or move; destinations added or
removed, operational alerts turned on or off, and event filters; correlation
turned on or off, thresholds, sources, and adapters. The diff shows three lines
around each change, with **Show all lines** for the rest. Added and removed
lines have `+` and `−` markers as well as different backgrounds. Confirming
sends the exact draft that was shown. A save with no changes sends nothing and
says `No changes to save.` Typed or saved secret values are never shown: a
changed alerting destination secret reads `changed` in the diff, and headers and
correlation HMAC `secret_env` values are masked the same way. Switching a
playbook to **Observe** checks takeovers first; the same review dialog then
holds the diff and the takeover confirmations, so there is never a second
dialog. Editing, a reload, or a new configuration revision closes the review
dialog and keeps the draft; late answers do not reopen it.

If a newer version arrives while you have unsaved changes, or the controller
refuses the save with a conflict, saving stays off. **Review the newer version**
shows it beside your draft, with the changed lines marked, and lets you copy the
draft; typed secrets are left out and listed so you can type them again. **Load
the newer version** then replaces the draft, and you make the change again.
Correlation settings, sources and webhook adapters share one file, so
**Detectors** has one form open at a time. The dashboard
asks before you leave a page with unsaved changes through its own links,
shortcuts or sign-out, or close the tab. It cannot ask when you use the browser's
Back button, and it drops drafts when the session ends or a different person or
role signs in.

The multi-signal correlation engine groups related attack events from multiple detection sources and uses corroboration to make high-confidence mitigation decisions.

When `enabled` is false (the default), the correlation engine is bypassed and events follow the direct path to policy evaluation — identical to pre-correlation behavior.

The example is the standalone `correlation.yaml` shape. To use the inline
fallback instead, nest it under a `correlation:` key in `prefixd.yaml`.

```yaml
# Enable the correlation engine
enabled: true

# Time window (seconds) for grouping signals by (victim_ip, vector).
# Events arriving within this window are added to the same signal group.
window_seconds: 300

# Global minimum number of distinct sources required before a signal group
# can trigger a mitigation. Must be at least 1; 0 is rejected.
min_sources: 1

# Global minimum derived confidence threshold (0.0-1.0).
# A signal group must reach this threshold (in addition to min_sources) before triggering.
# A threshold of 0.0 would admit omitted, null or explicit zero confidence.
confidence_threshold: 0.5

# Exponential half-life applied to per-event confidence contributions when
# computing derived_confidence. 0 disables decay (default). When set, an
# event's effective weight is multiplied by 0.5^(age_seconds / H), so
# older corroborating evidence smoothly loses influence. See ADR 022.
# Must satisfy 0 <= H <= 10 * window_seconds.
confidence_decay_half_life_seconds: 0

# Default weight for sources not listed below
default_weight: 1.0

# Per-source configuration: weight and type for known detection sources.
sources:
  fastnetmon:
    weight: 1.0
    type: detector
  alertmanager:
    weight: 0.8
    type: telemetry
```

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `enabled` | boolean | `false` | Whether the correlation engine is active |
| `window_seconds` | integer | `300` | Time window for grouping signals (seconds) |
| `min_sources` | integer | `1` | Minimum distinct sources to trigger mitigation; must be at least 1 and values below 1 are rejected |
| `confidence_threshold` | float | `0.5` | Finite minimum derived confidence to trigger, from 0.0 through 1.0; 0.0 admits omitted, null or explicit zero confidence |
| `confidence_decay_half_life_seconds` | integer | `0` | Exponential half-life (seconds) for time-decaying per-event confidence contributions; 0 disables decay. Bounded by `10 × window_seconds`. See [ADR 022](../adr/022-confidence-decay.md). |
| `default_weight` | float | `1.0` | Finite, nonnegative weight for unknown/unconfigured sources |
| `sources` | map | `{}` | Per-source weight and type configuration |

**Source Configuration:**

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `weight` | float | `1.0` | Finite, nonnegative weight in derived confidence computation (higher = more influence) |
| `type` | string | `""` | Descriptive type (`detector`, `telemetry`, `manual`) |
| `mode` | string | `primary` | `primary` = can trigger mitigations; `corroborating` = only strengthens other sources (ADR 021) |
| `reports_end` | boolean | absent (off) | `true` when the source reports the end of each attack. See [open attacks](#open-attacks). |
| `heartbeat_interval_seconds` | integer | absent (off) | Maximum gap between [heartbeats](#detector-heartbeats), 60 to 86400 seconds inclusive. |
| `heartbeat_traffic` | boolean | `false` | Expect traffic counter progress within the same interval. `true` requires an interval. |
| `match_dimensions` | list | `[]` | Required when `mode=corroborating`. Drawn from `customer_id`, `pop`, `service_id`, `interface`. Must be empty when `mode=primary`. |

NaN and infinity are rejected on settings load, standalone correlation load,
reload and API edits, including JSON numbers that overflow these `f32` fields.
Finite weights have no additional upper limit. Rejected edits leave the saved
file and active correlation configuration unchanged; rejected reloads preserve
the active correlation configuration.

**Corroborating sources example:**

```yaml
sources:
  fastnetmon:
    mode: primary        # default; can trigger mitigations
    weight: 1.0
    type: detector
  router-cpu:
    mode: corroborating  # strengthens groups but never fires alone
    weight: 0.5
    type: telemetry
    match_dimensions: [pop, customer_id]
```

Corroborating sources post to `POST /v1/signals/corroborator` instead of
`/v1/events`. Ban events from these sources are rejected on `/v1/events`,
`/v1/events/batch` and the Alertmanager, FastNetMon and webhook adapters.
Each signal must populate at least one of its declared `match_dimensions`.
Matching against open signal groups uses OR across
**declared** dimensions only — a source declared for `[pop]` cannot
attach via an undeclared `customer_id`/`service_id`/`interface` even if
those values happen to match. A signal group must contain at least one
primary event before it can trigger a mitigation — corroborators alone
are never sufficient. Misconfiguration (`mode=corroborating` with empty
`match_dimensions`, or `mode=primary` with non-empty `match_dimensions`)
is rejected both on `PUT /v1/config/correlation` and on daemon boot.
See [ADR 021](../adr/021-corroborating-signals.md) and
[docs/how-to/detectors/corroborating-signals.md](../how-to/detectors/corroborating-signals.md).

#### Detector heartbeats

Set a maximum gap in `correlation.yaml`, even with correlation off. For a
detector that sends a [heartbeat](api.md#detector-heartbeat) every 30 seconds:

```yaml
sources:
  fastnetmon:
    heartbeat_interval_seconds: 90
    heartbeat_traffic: true
```

Use `http.auth.mode: credentials`. Source names must match
`^[a-z0-9][a-z0-9_-]{0,63}$`. Issue an ingest token for the source and POP.
A watch does not require a token to exist at configuration time. An ingest
grant still authorizes reports. Use distinct source names and grants for
independent monitors. A second sender with the same name can mask silence.

Leave traffic monitoring off on quiet feeds. Changing the interval preserves
receipts, but a longer one does not end an open fault: that needs a new
heartbeat or new progress. Turning traffic monitoring off drops only traffic
evidence. Remove both settings and reload to retire a watch. Restoring it
starts a new wait. A restart, takeover or failed token-store lookup clears
local evidence. A heartbeat's lookup fails if it takes longer than one second.
After a failure, prefixd checks the token store every five seconds and starts
the wait when a read succeeds within one second. While the store stays slower
than that, heartbeats get `503`, every watch shows `unknown` with the reason
`credential_store_unavailable`, `operations` in health detail stays
`not_confirmed`, and no silent detector is reported. Automation pause leaves
watches running.

On **Detectors**, edit the source and set **Longest gap (seconds)**.
Select **Expects traffic counters** only if the detector measures traffic
and the counters should keep advancing. Clear the gap to stop both checks.
**Last report** tracks attack reports, not liveness. **Last heartbeat**
shows check-ins even for detectors that have never reported an attack.
A failed or old health read cannot confirm a check-in. See also
[status and doctor](cli.md#detector-watches-in-status).

A source that misses its gap, or whose expected counters stop, opens an
[operational incident](../how-to/alerting.md#when-a-detector-goes-silent) on
the active enforced controller. Destinations with `operations: true` receive
it. No rule changes. Keep the watches the same on all controllers of a POP: a
source that is missing after a takeover counts as removed, not as silent.

#### Open attacks

Many detectors report an attack once and stay silent until it is over.
With `reports_end: true` for a source, prefixd keeps each of its attacks open
until the end arrives, shows which open attacks have no rule, warns with
[`attack.ending`](../how-to/alerting.md#rules-close-to-automatic-stop) before a
live rule's automatic stop, and sends
[`attack.unprotected`](../how-to/alerting.md#open-attacks-without-a-rule) when
it has no live rule, when some rules were refused and at least one is live, or
when the attack is `unknown` whether or not it has a live rule. The two alerts
are independent.

At half the current playbook TTL remaining, prefixd can extend a live detector
FlowSpec rule if an open attack still qualifies for that same rule. Renewal
stops at the attack's age for the rule's action or the rule lifetime limit,
whichever comes first. It never recreates an expired rule or extends a
blackhole or manual mitigation. When a live enforced FlowSpec rule approaches
its automatic stop, an operator can extend it by ID
(`POST /v1/mitigations/{id}/extend`); the attack age does not cap an operator
extension. A rule at `guardrails.max_lifetime_seconds`, a blackhole or a
dry-run simulation cannot be extended through the FlowSpec extension endpoint; a
live enforced blackhole can get a later end through [Change Upstream
Blackhole](api.md#change-upstream-blackhole). After the rule stops, a new rule
can be created, and a simulation needs enforced mode for protection. Every attack that
holds the rule counts, not only those shown in the event detail's first 20
rules. The rule's automatic stop is the latest stop of those attacks, capped by
`guardrails.max_lifetime_seconds`. When no source has `reports_end: true`, a
rule uses its own deadline: `GET /v1/events/{id}` reports `automatic_stop_at`
equal to `expires_at` and `no_renewing_attack` for an otherwise eligible rule. See the [event detail
fields](api.md#get-event).

```yaml
sources:
  fastnetmon:
    weight: 1.0
    type: detector
    reports_end: true
```

- It works with `enabled: false` too. A missing key means off. The
  `correlation.yaml` of a new install sets it for `fastnetmon` and
  `alertmanager`; an upgrade changes no existing file.
- Turn it on only for a source that sends an unban or a resolve. Otherwise each
  attack stays open until its [maximum age](#timers). Alertmanager needs
  `send_resolved: true`, which prefixd cannot see.
- A ban needs an event ID to open an attack. Paused, outgoing-only and
  `attack_already_ended` reports open none. Neither do bans stored before
  the setting was on.
- An attack ends with the detector's unban or resolve, when a person withdraws
  its last live rule, when a safelist entry covers the address, when the setting
  is turned off, at the maximum age, or when the controller restarts in the
  other operation mode. An ended attack never opens again.
- An unban covers every stored attack it selects, including one whose answer
  is still missing. Even with this setting off, a matching unban received up
  to 24 hours before the ban prevents it from creating or extending a rule.
  See [late detector reports](../how-to/upgrading.md#late-detector-reports).
- While any source has the setting on, an unban keeps a rule that another open
  attack lists and answers
  [`rule_kept`](api.md#event-outcomes) if it changed no rule. This also spares the
  rule from the unban of a source with the setting off. A source without it
  protects no rule. A rule can also be kept without another open attack, if the
  report that changed it last [has no stored end](api.md#ingest-attack-event). An
  unban never withdraws a rule that another source created.
- Entries from `safelist.prefixes` end attacks when a controller first takes the
  fence, before it accepts bans.
- A safelist entry does not end an attack whose ban another POP is storing at
  the same moment.
- Turning the setting on first ends the attacks that are still open from the last
  time it was on. If those ends cannot be stored, the save or reload is refused
  and nothing changes. Turning it off needs no such step.
- An attack can reappear if the controller changed its operation mode or setting
  or lowered the maximum age, stored no end in that run, and was restarted with
  the old value.
- Load, reload, `prefixd --check` and `PUT /v1/config/correlation` refuse
  `reports_end: true` for a corroborating source, for `fastnetmon-hostgroup`,
  and for a webhook adapter without `fields.source_id` and `fields.action`.
- Adding or renaming an inventory service does not by itself stop renewal.
  The customer must stay the same, and the current playbook must still
  select the same match (including ports), action and rate. The attack type
  may differ from the one that created the rule.
- A rule with an old-format scope hash is not renewed.
- `GET /v1/events/{id}` shows each live rule's `automatic_stop_at` in UTC and
  `renewal_blocked_reason` when renewal is blocked. List pages omit both fields.
  A failed read is an error, never a blank or guessed reason.
- An `unknown` attack is reported by `attack.unprotected` whether or not it has
  a live rule. A partly refused attack with at least one live rule is reported
  too. `attack.unprotected` is independent of `attack.ending` and alert
  subscriptions: each is reported once per attack for that state, and a
  destination subscribed to both can receive both messages for one attack.

`prefixd --check` prints the setting and the ages for each source, and
`GET /v1/health/detail` returns them as `open_attacks`.

**Derived confidence** is computed as a weighted average:

```
derived_confidence = sum(event_confidence_i × source_weight_i) / sum(source_weight_i)
```

Values are weighted by each source's weight and, when
`confidence_decay_half_life_seconds` is enabled, by event age. Events with null
or missing confidence contribute 0.0, as do events that sent an explicit 0.0.

`corroboration_met` means the group passed at least once. A pass survives
decay, a restart and an equivalent save within the open window. It counts
only for the same named playbook, policy, effective thresholds, half-life
and source settings. A fresh pass replaces it, even when another POP earned
the previous pass. Switching to observe and back can reuse an unchanged
pass if nothing replaced it.

Any change to `sources`, even for an unrelated detector, makes open groups
qualify again. Existing members keep their original weights and roles until
the window ends. Changing a webhook adapter's name, `root_path`,
`fields.confidence`, `transforms.confidence` or `confidence_scale` also
requires a fresh check. Changing `window_seconds` alone does not: open
groups keep their deadlines.

Saving withdraws nothing. The next new report uses the new rules. Loosening
a gate can let that report through. Tightening it can stop a live rule from
being extended, so the rule expires at its TTL. Check expiry before saving.
Repeating an event ID that prefixd has already answered does not run the
gate again.

Until the group qualifies, a ban returns `awaiting_corroboration` with a
[reason](api.md#ingest-attack-event) comparing the group's score or source
count with the effective minimum. The defaults (`min_sources: 1`,
`confidence_threshold: 0.5`) let one trusted detector qualify alone, but not
on a first event with no score. Raise the source minimum to require more
than one detector.

#### Per-Playbook Correlation Overrides

Playbooks can override global `min_sources` and `confidence_threshold`. The playbook that supplies the action supplies the overrides, including after a `udp_amplification` event falls back to a `udp_flood` playbook. Add a `correlation` section to any playbook in `playbooks.yaml`:

```yaml
playbooks:
  - name: udp_flood_corroborated
    match:
      vector: udp_flood
    correlation:
      min_sources: 2           # Require corroboration for UDP floods
      confidence_threshold: 0.7
      confidence_decay_half_life_seconds: 60   # Faster decay for noisy vector
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 120
```

When a playbook has no `correlation` override, the effective global defaults
from `correlation.yaml` are used (or the inline `prefixd.yaml` section when
that file is absent).

| Override Field | Type | Description |
|----------------|------|-------------|
| `min_sources` | integer | Override global min_sources for this playbook; must be at least 1 |
| `confidence_threshold` | float | Finite minimum from 0.0 through 1.0; 0.0 admits omitted, null or explicit zero confidence |
| `confidence_decay_half_life_seconds` | integer (optional) | Override global half-life. `0` explicitly disables decay for this playbook even when the global is non-zero; omit to inherit the global value. |

#### Hot Reload

Correlation config changes take effect on `POST /v1/config/reload` without restart (same as inventory and playbooks).

#### Generic Webhook Adapters

For detection or telemetry systems without a native adapter (Alertmanager, FastNetMon), configure a generic webhook adapter. Each entry becomes a new endpoint at `POST /v1/signals/webhook/{name}` that accepts arbitrary JSON and maps it to an `AttackEvent` via JSONPath.

```yaml
correlation:
  webhook_adapters:
    - name: radware                       # URL-safe: [a-z0-9-]{1,64}
      description: "Radware DefensePro"
      enabled: true
      auth:
        type: hmac                        # hmac | bearer | none
        secret_env: PREFIXD_WEBHOOK_RADWARE_SECRET
        header: X-Signature-SHA256
        algorithm: sha256                 # sha256 only in v1
      root_path: "$.alerts[*]"            # optional: iterate an array
      fields:
        victim_ip: "$.target.ip"          # REQUIRED
        vector: "$.alert_type"
        timestamp: "$.time"
        bps: "$.traffic.bps"
        pps: "$.traffic.pps"
        confidence: "$.score"
        source_id: "$.id"
        top_dst_ports: "$.ports"
        top_src_ports: "$.reflector_ports" # UDP source ports, read on bans only
        action: "$.action"                # "ban" (default) or "unban"
      vector_map:                         # normalize detector strings
        UDP_FLOOD: udp_flood
        SYN_FLOOD: syn_flood
        NTP_AMP: udp_amplification
      default_vector: unknown
      confidence_scale: 100               # divide extracted value by this
      source_id_prefix: "radware-"
      transforms:                         # optional per-field transforms
        bps:
          type: unit_conversion           # Mbps -> bps
          multiplier: 1000000
        vector:
          type: regex_extract             # pull "udp_flood" out of free-form text
          pattern: "(\\w+)_flood"
          group: 0                        # 0=whole match, 1+=capture group N
        pps:
          type: computed                  # derive pps from packets/second fields
          paths:
            - "$.metrics.packets"
            - "$.metrics.duration_inv"
          scale: 1.0
```

**Adapter schema:**

| Field | Required | Type | Description |
|-------|----------|------|-------------|
| `name` | yes | string | URL path segment, `[a-z0-9-]{1,64}` |
| `description` | no | string | Human-readable label |
| `enabled` | no | boolean (default `true`) | Disabled adapters return 404 |
| `auth` | yes | object | Authentication scheme (see below) |
| `root_path` | no | JSONPath | When set, each match produces one event |
| `fields.victim_ip` | yes | JSONPath | String extraction; must parse as an IP |
| `fields.vector` | no | JSONPath | String; normalized via `vector_map` + `default_vector` |
| `fields.timestamp` | no | JSONPath | RFC 3339 string; defaults to receive time |
| `fields.bps` / `fields.pps` | no | JSONPath | Numbers |
| `fields.confidence` | no | JSONPath | Number; scaled via `confidence_scale`, clamped to `[0,1]` |
| `fields.source_id` | no | JSONPath | String/number; becomes `event_id` with optional prefix |
| `fields.top_dst_ports` | no | JSONPath | On bans, select one array of integer destination ports (0–65535). Missing, `null` or `[]` means no ports reported. `0` means fragments or unknown and never becomes a rule port. A bad entry or multiple matches reject the event. Ignored on unban. |
| `fields.top_src_ports` | no | JSONPath | Same format and ban-only checks as `top_dst_ports`. Report at most 64 UDP source ports in detector rank order. Policy keeps ports in the [reflector-port library](#amplification) |
| `fields.action` | no | JSONPath | `ban` (default) or `unban` |
| `vector_map` | no | map | Raw detector string → prefixd vector name (`udp_flood`, `udp_amplification`, `syn_flood`, `ack_flood`, `icmp_flood`, `unknown`) |
| `default_vector` | no | string | Fallback when vector missing or not in map |
| `confidence_scale` | no | float | Divisor (e.g. `100` for 0–100 scales) |
| `source_id_prefix` | no | string | Prefix prepended to extracted `source_id` |
| `transforms` | no | map | Per-field transforms applied post-extraction (see below) |

Every `fields.*` JSONPath must select at most one value. A missing path keeps
the field's default: `ban` for action, receipt time for timestamp, absent
rates, confidence, source ID and ports, and `unknown` or `default_vector` for
vector. A `null` value keeps that default for action, vector, rates,
confidence, source ID and ports; `victim_ip` is required, so a missing or null
`victim_ip` is refused, and a null `timestamp` refuses a ban and becomes the
receipt time for an unban. Selecting several values rejects the event with a
mapping error (`validation_failed`), including each path of a `computed`
transform. An unban still reaches its rules when `timestamp`, `bps`, `pps`,
`confidence` or either port path selects several values: those fields are
dropped as they are for a bad value. Several matches on `action`, `vector`,
`victim_ip` or `source_id` refuse the event.

Untransformed `bps` and `pps` JSON integers retain their exact signed 64-bit
values, including both endpoints. Fractional sizes round down, so a ban with
`-0.5` is refused as negative. Floating-point values and transform results must be
finite and strictly between `-2^63` and `2^63`; otherwise a ban gets a per-item
mapping error and an unban drops the size. The floating
lower endpoint is rejected because the JSON parser can round an integer below
`i64::MIN` to that same value. Use an untransformed integer for exact `i64::MIN`.
Transforms use ordinary `f64` arithmetic and can round large integers; they do not
preserve arbitrary integer precision. Missing, null and nonnumeric rate fields
remain absent.

**Field transforms.** Each entry in `transforms` maps a field name to a single transform. Only `bps`, `pps`, `confidence` (numeric) and `vector` (string) accept transforms; the daemon rejects the adapter at load time if a transform is attached to a different field or with the wrong shape.

| `transforms.<field>.type` | Applies to | Other keys | Behavior |
|---|---|---|---|
| `unit_conversion` | `bps`, `pps`, `confidence` | `multiplier` (float, must be finite) | Multiplies the extracted value. Use for `Mbps→bps` (`1_000_000`), `kpps→pps` (`1000`), `%→ratio` (`0.01`). Missing values stay `None`. |
| `regex_extract` | `vector` | `pattern` (string regex), `group` (int, default `0`) | Replaces the extracted string with `captures.get(group).as_str()`. No match ⇒ field is treated as missing and falls through to `vector_map` / `default_vector`. The regex is compiled once at config load. |
| `computed` | `bps`, `pps`, `confidence` | `paths` (array of JSONPath), `scale` (float, default `1.0`) | Bypasses the field's primary `fields.<name>` JSONPath. Evaluates `scale * Π(extract(path_i))`. Any path that resolves to null or non-number ⇒ field is `None`. Useful for fields not directly present in the payload (e.g. derive `bps = packets × avg_size × 8`). |

For `confidence`, the order of operations is: JSONPath extract → transform → `confidence_scale` divisor → clamp to `[0, 1]`.

**Authentication:**

| `auth.type` | Meaning |
|-------------|---------|
| `hmac` | HMAC-SHA256 over the raw body. `auth.header` is the request header (default `X-Signature-SHA256`). `auth.secret_env` names the env var holding the secret: it must be `PREFIXD_WEBHOOK_` followed by one or more of `A-Z`, `0-9` or `_`, and hold at least 32 bytes. Comparison is constant-time. Hex digest may be prefixed with `sha256=`. The verified signature grants the adapter's name as source; `Authorization` is ignored. |
| `bearer` | An ingest token bound to the adapter's name in `Authorization: Bearer`, or an Admin. |
| `none` | No credential of its own; refused unless `http.auth.mode` is `none`. |

The adapter's name is the source of every event it maps. These refusals hold
at startup, on reload and through `PUT /v1/config/correlation`, and read the
auth mode and both allowlists from `prefixd.yaml`: `auth.type: none` outside
`none` mode; an HMAC adapter named in `blackhole.detector_sources` or
`guardrails.detector_prefix_sources` without `fields.source_id`, since HMAC
carries no nonce and the event ID is what makes a replayed signed ban a
duplicate; an HMAC adapter that maps `fields.action` without
`fields.source_id`, since the event ID is what makes a replayed signed unban
reuse its original targets; and a `secret_env` that is unset or shorter than 32
bytes. The error names the variable, never its value. A `secret_env` that is not
a valid `PREFIXD_WEBHOOK_` name is refused even on a disabled adapter, and the
error never repeats it.

**JSONPath quick reference** (RFC 9535 via `serde_json_path`):

- `$.field` — root field lookup
- `$.a.b.c` — nested lookup
- `$.items[0]` — array index
- `$.items[*]` — array iteration (only meaningful as `root_path`)
- `$.items[?(@.severity=="high")]` — filter expression

**Weighting:** To weight a webhook adapter's events in correlation, register its name in `sources:` alongside detector/alertmanager:

```yaml
sources:
  radware:
    weight: 1.2
    type: detector
```

Adapters not listed fall back to `default_weight`.

### Shutdown

```yaml
shutdown:
  # Seconds to wait after signaling reconciliation to stop
  drain_timeout_seconds: 30
```

Shutdown signals reconciliation to stop and waits for the configured drain
period before continuing server shutdown. The drain does not prove that
in-flight requests or reconciliation have completed. After it, the listener
stops accepting connections and gives open ones up to 30 seconds
(`GRACEFUL_SHUTDOWN_TIMEOUT` in `src/api/listener.rs`) to finish, then closes
them. Idle connections close at once, so only a request still in progress uses
that time. Shutdown does not withdraw rules from the independent speaker.
Controller-driven TTL cleanup requires the controller to run; unleased rules
can remain while prefixd is stopped.

The default drain is 30 seconds. The shipped Compose configuration files set
5 seconds because the stack runs one controller and has no load balancer to
drain from. New reports get `503` and expiry stops during the drain, so a longer
one than needed only delays the restart. Raise it when a load balancer routes
traffic to prefixd, so it has time to move traffic off a draining controller.

For the shutdown log, prefixd counts active mitigations during the first and
last two seconds of the drain. Neither count extends the drain. With a drain
under four seconds, prefixd samples only at the start. With no drain, it skips
both counts. If a count fails or times out, prefixd logs a warning and omits
`active_mitigations` rather than reporting zero.

The service manager must wait longer than the drain plus those 30 seconds
before it kills prefixd. With the 30-second default drain, that is up to 60
seconds; the shipped Compose configs' 5-second drain needs up to 35. The
Compose controller services set `stop_grace_period: 65s`, which covers the
default, and systemd's default `TimeoutStopSec` is 90 seconds. Raise them with
`drain_timeout_seconds`. Lease renewal continues during the drain, so the
drain does not shorten the time leased rules survive after prefixd exits.

Only `drain_timeout_seconds` is accepted in `shutdown`; unknown fields cause a
configuration error. The removed `preserve_announcements` key below fails
with a message naming it.

### Blackhole

Remotely triggered blackhole (RTBH) host routes, a second mitigation kind
([ADR 027](../adr/027-blackhole-mitigations.md)). The block is off by default
and optional. An Admin's manual request through
[`POST /v1/mitigations`](api.md#manual-blackhole) creates a blackhole, and so
does a [playbook `blackhole` step](#blackhole-steps) for an event whose
`source` is listed in `detector_sources`. That source is the one the event's
credential is bound to ([source binding](api.md#source-binding)), so the list
is authorization: an Operator never reaches a detector blackhole.

```yaml
blackhole:
  # Off by default. Startup refuses enabled: true unless the speaker backend
  # has the blackhole capability (rustbgpd) and the safelist is not empty.
  enabled: false

  # Discard next hop per family. Enabling needs at least one; a victim whose
  # family has none is refused.
  next_hop_ipv4: 192.0.2.66
  next_hop_ipv6: "2001:db8::66"

  # Added to BLACKHOLE (65535:666), which every blackhole carries.
  communities: ["64496:666"]          # ASN:value, each 0-65535
  large_communities: ["64496:0:666"]  # global:local1:local2

  # A nonzero TTL is required and capped here, on creation and on change.
  max_ttl_seconds: 3600

  # Active blackholes, separate from the FlowSpec active quotas.
  max_active_per_pop: 10
  max_active_global: 50

  # Event sources allowed to trigger a playbook blackhole step. Empty refuses
  # every detector. In enforced mode, a nonempty list also opts in to
  # detector blackholes without the rustbgpd injection lease.
  detector_sources: [fastnetmon]

  # Add new enforced blackholes under the owner-scoped rustbgpd injection
  # lease (any supported rustbgpd). If prefixd stops while the speaker runs,
  # the speaker removes them within one lease.
  leased: false
  lease_seconds: 60
```

| Key | Default | Validation |
| --- | --- | --- |
| `enabled` | `false` | Startup also refuses it without the speaker's blackhole capability or with an empty safelist, in dry-run and enforced modes |
| `next_hop_ipv4` | unset | An IPv4 nonzero unicast address |
| `next_hop_ipv6` | unset | An IPv6 nonzero unicast address |
| `communities` | `[]` | At most 64 entries of `ASN:value`; `65535:65281` (`NO_EXPORT`), `65535:65282` (`NO_ADVERTISE`) and `65535:65283` (`NO_EXPORT_SUBCONFED`) are refused because they can stop the route reaching the router |
| `large_communities` | `[]` | At most 32 entries of three colon-separated 32-bit values |
| `max_ttl_seconds` | `3600` | Nonzero |
| `max_active_per_pop` | `10` | Counted at the configured `pop` |
| `max_active_global` | `50` | Counted across every POP sharing the database |
| `detector_sources` | `[]` | Sources matching `^[a-z0-9][a-z0-9_-]{0,63}$`, matched exactly against an event's bound `source`. An HMAC webhook adapter named here must map `fields.source_id` |
| `leased` | `false` | Startup refuses `true` if the controller cannot list the owner's leases, and refuses `false` while leased blackholes are active or awaiting withdrawal |
| `lease_seconds` | `60` | `5..=3600`, validated even while `leased` is false. Every leased add and renewal uses it |
| `upstreams` | `[]` | See [transit providers](#transit-providers) |

prefixd validates every key at load, even when `enabled` is false, and
unknown keys in `blackhole` fail configuration loading. Scope routes in the
receiving router's import policy or the speaker's export policy, not with
`NO_EXPORT` at injection. Each POP's controller sets its own block. A
blackhole keeps its next hop and standard communities, so a configuration change
affects only new blackholes. Adding a provider to a live rule adds that provider's
configured marker to the existing route.

The two community caps keep every blackhole inside one 4,096-octet BGP
message, the size every peer accepts without the extended message capability
(RFC 8654). The worst case is an IPv6 route with both lists full, sent to a
peer to which export adds as much as it can:

| Part | Octets |
| --- | --- |
| Message header, withdrawn routes length, path attribute length | 19 + 2 + 2 = 23 |
| `ORIGIN` | 3 + 1 = 4 |
| `AS_PATH` and `AS4_PATH`, each with one prepended 4-octet AS | 9 + 9 = 18 |
| `LOCAL_PREF` and `MED` | 7 + 7 = 14 |
| `MP_REACH_NLRI`: AFI, SAFI, a 32-octet global and link-local next hop, an Add-Path identifier and the `/128` | 3 + 58 = 61 |
| `COMMUNITIES`: 64 configured plus BLACKHOLE | 4 + 65 × 4 = 264 |
| `LARGE_COMMUNITIES`: 32 | 4 + 32 × 12 = 388 |
| **Total** | **772** |

prefixd itself sends only `ORIGIN`, an empty `AS_PATH`, the next hop and the
communities; the other rows are what a speaker may add per peer. An IPv4 route
needs 727 octets. The remaining 3,324 octets leave room for communities that
the speaker's export policy adds. prefixd validates the caps at load, in
`prefixd --check` and at startup, and the error names the key, its count and
the cap. GoBGP has no blackhole support, so the caps bound only the rustbgpd
path.

`next_hop_ipv4` and `next_hop_ipv6` refuse `0.0.0.0` and `::`, which speakers,
including rustbgpd from 0.79.0, read as next-hop-self: RTBH needs the discard
next hop that the edge routers map to null.

> **RPKI filters.** A blackhole `/32` or `/128` is usually longer than its
> covering ROA's maxLength, so it is RPKI-Invalid where it is validated. A
> policy that drops Invalid routes before it accepts BLACKHOLE then drops every
> blackhole. This applies to receiving routers and, from rustbgpd 0.87.0, to the
> speaker's own export policy. Permit BLACKHOLE (`65535:666`) before any such
> filter on every validating hop, or exempt the RTBH sessions, then test one ban
> end to end. [RPKI filters](speaker-backends.md#router-and-speaker-requirements)
> has the details and an example for rustbgpd.

Blackhole guardrails are stricter than FlowSpec's and do not use the
`guardrails` prefix bounds or the `timers` TTL bounds. A blackhole is an IPv4
`/32` or IPv6 `/128` with no other match term (protocol, ports, fragment or
packet length) and no rate. Its victim must be
owned in inventory, even for a manual request, and must not be safelisted,
unspecified, loopback, multicast, link-local, IPv4 broadcast, IPv4-mapped
IPv6 or a configured next hop. A detector event's IPv4-mapped host reaches
these checks as its IPv4 address; manual input with a mapped destination, and
a mapped detector prefix event ([ADR 033](../adr/033-detector-prefix-mitigations.md)),
are refused with `400` before them. The blackhole quotas are checked in the same
locked admission transaction as the [quotas](#quotas), so concurrent
admissions cannot exceed them. FlowSpec active quotas do not apply to
blackholes, and blackholes do not consume FlowSpec slots. The shared
`max_new_per_minute` still applies. A quota rejection names `blackhole_pop`
or `blackhole_global`.

#### Transit providers

`upstreams` describes the transit providers that accept blackholes through your
edge router
([ADR 029](../adr/029-upstream-blackholing.md#amendment-2026-12-25-edge-router-first-and-selected-providers)).

An Admin names them in `upstreams` of a
[manual blackhole](api.md#blackhole-at-transit-providers), then can add providers or
set a later end on a live rule with [Change Upstream
Blackhole](api.md#change-upstream-blackhole). The address is then offline for
everyone behind those providers, for at most one hour. Playbooks and detectors
never use the list: their blackholes stay local. The rule shows how far the route
got, as far as your edge router. Follow
[blackhole at transit providers](../how-to/transit-blackhole.md) for the router side and
the practice test.

```yaml
blackhole:
  enabled: true
  leased: true
  next_hop_ipv4: 192.0.2.66
  upstreams:
    - name: transit-a
      marker: "64500:900:1"
      prefixes: ["203.0.113.0/24"]
      edge_routers: ["198.51.100.9"]
      tested_ipv4: 2026-12-20
```

| Key | Meaning | Refused |
| --- | --- | --- |
| `name` | The provider's name in requests and answers | Empty, longer than 64 bytes, with surrounding spaces or control characters, or used twice |
| `marker` | Internal large community (`global:local1:local2`) that the edge router matches to pass the route to this provider | Used twice, or also in `large_communities` |
| `prefixes` | Networks for which the provider agreed to accept blackholes | An empty list, a network twice, one with host bits set (`203.0.113.7/24`) or an IPv4-mapped one |
| `edge_routers` | Speaker peers that carry the route to this provider, not the provider's own addresses. If the speaker has the same link-local address as a peer on more than one interface, the state of this provider is always `unknown` | An empty list, an address twice or an IPv4-mapped one |
| `tested_ipv4`, `tested_ipv6` | Date of the last practice test for each family. Leave it out if there was none | Not a date. Write `YYYY-MM-DD` |

A nonempty list also needs `enabled: true`, `leased: true` and a speaker with the
injection lease (rustbgpd). `large_communities` and all markers together can have
at most 32 entries. Startup, reload and `prefixd --check` refuse all of this. Errors
name the provider, never its marker.

A provider prefix can be an aggregate whose parts belong to several customers. If it
overlaps no inventory prefix and no asset address, startup, reload and
`prefixd --check` warn with the provider and the prefix. Startup and
`prefixd --check`, but not a reload, also warn about a nonempty list with
`http.auth.mode: none`, where anyone who can reach the API can blackhole a customer
address at a provider. They refuse neither, so a
provider prefix left behind by a removed customer never blocks a reload or the next
start.

Startup also reads the active blackholes of its POP and those awaiting
withdrawal. It refuses, naming the rows, when one of them carries a configured
marker without having been made for this provider, for example after a value moved
from `large_communities` to `marker`. This check runs at startup only: it does not
repeat when a standby takes over, and `--check` cannot do it, because it does not
open the database. Never reuse the marker of a removed provider: a router may
still have its policy.

Configuration changes never rewrite stored rows. A provider removed from
`blackhole.upstreams`, or whose stored marker differs, shows `unknown` with a
warning; the rule stays until its end, and a change request that would add a
provider or set a new end returns `409`. Withdraw the whole rule to remove it.
Adding a provider to a live rule uses the provider's configured marker, while the
route keeps its frozen next hop and standard communities.

#### Blackhole steps

A playbook step with `action: blackhole` creates a blackhole for the event's
victim. It takes `ttl_seconds` and no `rate_bps`; the route matches only the
victim's `/32` or `/128`, whatever ports the detector reports.

```yaml
playbooks:
  - name: fastnetmon_rtbh
    match:
      vector: udp_flood
    steps:
      - action: blackhole
        ttl_seconds: 1800
```

- **Source allowlist.** Only an event whose `source` is listed in
  `blackhole.detector_sources` reaches the step, for creation and for
  extension. Other sources get `422` and count under
  `prefixd_guardrail_rejections_total{reason="BlackholeSourceNotAllowed"}`.
  The `source` is the one the event's credential is bound to
  ([source binding](api.md#source-binding)), so the list is authorization: an
  ingest token bound to a listed source, the HMAC adapter of that name or an
  Admin reaches the step, and an Operator never does.
- **Not with rules.** A blackhole drops all traffic to the victim, so it never
  combines with the narrowed rules of [ADR 028](../adr/028-amplification-matches.md).
  A blackhole step carries no `rules`, a rule cannot use `action: blackhole`,
  and a blackhole step in a `udp_amplification` playbook is refused at load,
  save and reload. An amplification event that falls back to `udp_flood` uses
  the `udp_flood` playbook, which may be a blackhole step.
- **TTL.** The step TTL must be at or below `max_ttl_seconds`. A repeated ban
  extends the blackhole to at most now plus `max_ttl_seconds`.
- **Startup, reload and save.** A blackhole step is refused when `enabled` is
  false or its TTL exceeds the cap. In enforced mode it is also refused
  unless `blackhole.leased` is true and the speaker supports injection
  leases, or `detector_sources` is nonempty. Leasing FlowSpec alone does
  not lease blackholes. Dry-run mode is not gated by the lease.
- **Unleased detector blackholes.** Without `leased`, an enforced deployment
  with a nonempty `detector_sources` runs detector blackholes unleased.
  Startup logs a warning, health detail reports
  `speaker.detector_unleased: true`, and `prefixd_blackhole_detector_unleased`
  is `1`. TTL expiry needs the running controller: if prefixd stays down
  while rustbgpd keeps running, detector blackholes stay announced until
  prefixd returns or an operator withdraws them. Alert on it with the
  [down alerts](../how-to/grafana.md#alert-rules).
- **Cleanup after downtime.** When prefixd returns, reconciliation at startup
  and on every pass first expires overdue blackholes through the normal
  withdrawal path. It then deletes a local route left behind by a terminal
  blackhole row of this POP, but only when the route exactly matches that
  row's saved prefix, next hop, communities and owner, and no live row or
  pending withdrawal holds it. Before deleting, reconciliation rereads that
  exact prefix in the local table under the lifecycle lock. An absent route is
  already gone and writes no audit; a changed, foreign, expired or ambiguous
  route, or a failed, partial or timed-out read, leaves it in place. A timed-out
  read also skips the remaining orphan candidates for that pass, while the rest
  of the pass still runs. The deletion is audited with the reason
  `orphaned after controller downtime`.
  Any other route is reported in
  `prefixd_unknown_local_routes{kind="blackhole"}` and left untouched.

#### Leased blackholes

With `leased: true`, new enforced blackholes, manual and detector, are added
with `AddLeasedPath` under the controller's injection owner
([ADR 027](../adr/027-blackhole-mitigations.md#owner-and-lease)). The owner
is `prefixd.<pop>.<hash>`, derived from the POP and the verified speaker
target, and stays the same across restarts. A separate task renews the
owner's lease about every `lease_seconds / 3`. If prefixd stops while
rustbgpd keeps running, the speaker removes the owner's routes within one
lease plus its RIB queue lag. That removes rustbgpd's local route only; other
routes the network holds can still apply.

- **Startup.** prefixd asks the speaker for its lease with
  `ListInjectionLeases`. A speaker without the RPC refuses startup. A live
  lease is adopted, and its reported remaining milliseconds seed the health
  countdown from the adoption request start, rounded up; they do not set the
  renewal interval or TTL bound. Every active leased blackhole is re-added
  under its recorded owner, with the safelist recheck. Startup also refuses when the
  speaker holds live routes under this owner that the database neither
  desires nor is withdrawing: another controller with the same POP is using
  this speaker. A route that exactly matches a terminal, enforced row of the
  POP is a leftover for reconciliation's orphan cleanup, not a collision.
  When the first ledger read cannot explain an owned route, startup re-reads
  the active rows and then the pending withdrawals once before refusing, so a
  route committed by another controller is accepted if it is committed by the
  time of the re-read. The fresh ledger must pass the same lease-setting
  checks, and a failed re-read refuses startup.
- **No fallback.** A failed leased add leaves the blackhole unconfirmed and is
  retried only as a leased add. If another owner, or no owner, holds the
  victim's route, the request gets `409`, the new row is withdrawn locally
  with the audit reason `untracked local route at admission` followed by
  `(owner_mismatch)`, `(key_unowned)` or `(unspecified)`, and nothing is deleted.
  The `409` body carries the same bounded reason; see
  [speaker ownership refusals](speaker-backends.md#blackhole-lifecycle-and-reconciliation).
- **Lost lease.** While an enforced controller holds a generation, a read-only
  `CheckLiveness` probe runs independently of renewal every two seconds, with a
  two-second deadline. A different nonzero incarnation drops that generation
  and wakes reconciliation for a full leased re-add. This is a probe cadence,
  not a recovery deadline: readiness, fencing, database access and sequential
  adds still affect completion. A refused renewal, a changed generation from
  an add, or an owned route with no lease time left also triggers recovery.
  Failed or zero-incarnation probes prove no restart and never
  refresh lease health. Lease expiry is never recorded as a withdrawal: the
  database intent stays as it was.
- **Recorded owner.** Each blackhole keeps the owner it was added under.
  Repair and deletion use that owner and never override another owner's
  route. A blackhole added unleased stays unleased until it is withdrawn or
  expires; extending it sends no add. Startup refuses `leased: false` while
  leased blackholes are active or awaiting withdrawal.
- **Dry-run.** `RenewLease` is a speaker mutation, so a dry-run controller
  probes and reports the lease but never renews it; health reports
  `not_renewing`. Switching an enforced leased controller to dry-run lets its
  leased FlowSpec rules and blackholes lapse within `lease_seconds`. Withdraw
  them before changing the mode, as the
  [upgrade guide](../how-to/upgrading.md#mitigation-origin-mode) already asks.
- **Database outages.** Renewal needs no database and no controller fence, so
  a PostgreSQL outage that puts the controller in standby does not drop leased
  blackholes while the leased routes are inside their TTL. Renewal is bounded
  rather than unbounded. The bound is the latest `expires_at` among the rows
  this owner holds: the read at the start of each reconciliation pass sets it,
  and every leased admission or TTL extension raises it at once. Renewal stops
  one margin after it, `max(lease_seconds,
  timers.reconciliation_interval_seconds + lease_seconds / 3)`, and rustbgpd
  removes the routes within one more lease. The bound is owner-wide: leased
  FlowSpec rules and leased blackholes share it, so every leased route lasts
  as long as the latest leased TTL during an outage. Unleased routes, pending
  rows and dry-run rows do not extend it. A read that succeeds again refreshes
  it and renewal resumes at once; expiry still withdraws a row whose TTL
  passed, and nothing is re-added for it. At startup an enforced controller
  seeds the bound from the stored active leased rows before its first renewal:
  an already-past latest expiry stops renewal at once, and an empty stored set
  stops renewal until a read or leased write confirms active intent. A failed
  startup read fails startup with the storage error before any renewal, like
  the other startup checks. A standby seeds the same way, and reads after
  startup keep the margin above. New adds and withdrawals wait for the fence.
  Health reports `renewal_stopped: "ttl_bound"` and `renew_until`; a stop at
  the bound is not a renewal failure. It reports `estimate_lapsed` while
  speaker confirmation is pending, `expired` only after a complete owner read
  confirms the held generation is dead, and `unknown` when that read fails or
  is unsupported. See
  [leased TTLs](../adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls).
- **Standby.** A standby controller reads active intent on the reconciliation
  interval, without mutating anything, so its unfenced renewal follows the
  same bound and a live lease stays live through a failover. A standby that
  cannot read stops renewing at its own bound and reports the lease state as
  `standby`, not `expired` or `estimate_lapsed`; a stopped standby performs no
  owner confirmation reads. A renewing standby may confirm a lapse.
- **Visibility.** Health detail reports `speaker.lease` (owner, state,
  generation, the last renewal, `renew_until` and `renewal_stopped`) and
  distinguishes `live` and `renewal_failing` with a positive countdown rounded
  up from the monotonic request start, `estimate_lapsed` and `unknown` with a
  null remainder, and confirmed `expired` with zero. A bounded single-flight
  owner read confirms a lapse off the request path at the earlier of a full
  lease since confirmed live proof or the sampled deadline; it never refreshes
  local proof, `renew_until`, attempt history or `renewal_overdue`, never
  writes, and does not change the renewal schedule or TTL bound. Health adds
  `lease_estimate_lapsed` and `lease_unknown` degraded reasons, and
  [metrics](api.md#metrics) export the same one-hot states. The independent
  `prefixd_injection_lease_renewal_overdue` gauge still reports local renewal
  risk regardless of confirmation success. See
  [injection lease](speaker-backends.md#injection-lease).

### Amplification

UDP reflection handling for the `udp_amplification` vector
([ADR 028](../adr/028-amplification-matches.md#5-vectors-playbooks-and-the-port-library)).
The section is optional; unknown keys are refused.

```yaml
amplification:
  # Minimum share of sampled UDP packets for a source port to count, where a
  # detector adapter has samples. Above 0, at most 1.
  min_src_port_share: 0.2
  # Optional. When absent, the built-in default below is used.
  # An explicit empty list disables event-derived source ports.
  reflector_ports:
    - { port: 123, name: ntp }
    - { port: 11211, name: memcached }
```

`reflector_ports` is the operator's statement of which UDP source ports are
safe to match. A `src_ports: from_event` playbook rule matches only event ports
in this library; other reported ports are dropped and logged. Two rules in one
step that resolve to the same match, even with different actions, admit one
rule: the first in ranked admission order wins and the later copy is ignored.
A port may appear once, and port 0 is refused. When no reported port
is in the library, the event is handled exactly as `udp_flood`.
`GET /v1/config/settings` reports the effective library and whether it is the
built-in default.

The built-in default, cited in ADR 028, is 17 (QOTD), 19 (CharGen), 53 (DNS),
111 (portmap), 123 (NTP), 137 (NetBIOS name service), 161 (SNMP), 389 (CLDAP),
427 (SLP), 520 (RIPv1), 1434 (MS-SQL resolution), 1900 (SSDP), 3283 (Apple
Remote Desktop), 3702 (WS-Discovery), 5353 (mDNS), 5683 (CoAP), 10001 (Ubiquiti
discovery), 11211 (memcached), 33848 (Jenkins discovery) and 37810 (DVR
DHCPDiscover). Changes to it are release notes.

> **DNS collateral.** Port 53 is in the default. While a source-port rule
> containing 53 lives, the victim also loses DNS replies from external
> resolvers it queries. If that is unacceptable, police the source-port rule
> instead of discarding it, remove 53 from `reflector_ports`, or safelist the
> victim.

`min_src_port_share` is read by the FastNetMon JSON endpoint, which keeps the
library ports whose share of sampled UDP packets in `packet_dump_detailed`
meets it. The Community notify script takes the same default from
`PREFIXD_SRC_PORT_MIN_SHARE`. Alertmanager and generic webhooks report
`top_src_ports` directly and are not resampled.

### Removed keys

Settings fail to load while any of these keys is present, at startup, on reload
and in `prefixd --check`. The error names the keys, not their values. For
moved settings it names the replacement key. Move the values before deleting
the old keys:

| Key | Removed in | Notes |
| --- | --- | --- |
| `guardrails.min_ttl_seconds`, `guardrails.max_ttl_seconds` | 0.31.0 | [Move each override to `timers`](../how-to/upgrading.md#flowspec-ttl-bounds) |
| `timers.quiet_period_after_withdraw_seconds` | 0.30.0 | Parsed but never read; remove it from `prefixd.yaml` |
| `http.auth.bearer_token_env` | 0.28.0 | The shared bearer token was removed; use [API tokens](api.md#api-tokens) |
| `escalation` | 0.20.0 | Playbooks select their first step |
| `http.auth.ldap`, `http.auth.radius` | 0.20.0 | Never implemented; credentials mode uses PostgreSQL operators |
| `timers.correlation_window_seconds` | 0.20.0 | The correlation engine uses `correlation.window_seconds` |
| `observability.audit_log_path` | 0.20.0 | Audit records are stored in PostgreSQL |
| `observability.metrics_listen` | 0.20.0 | Metrics are served on `http.listen` |
| `shutdown.preserve_announcements` | 0.20.0 | Shutdown always leaves speaker rules in place |

The value `http.auth.mode: bearer` is refused the same way, with an error that
points to the [upgrade guide](../how-to/upgrading.md#source-bound-ingest-tokens).

Other unknown keys keep their existing handling: `bgp`, `observability`,
`shutdown`, `blackhole`, `amplification` and `scrubber` reject them; the other
sections ignore them.

---

## inventory.yaml

Maps IP addresses to customers and services. An IPv4-mapped IPv6 prefix or
asset is refused at load, naming the IPv4 form, because victims are matched as
IPv4 and it would never own one.

### Basic Structure

```yaml
customers:
  - customer_id: acme
    name: "ACME Corporation"
    prefixes:
      - "203.0.113.0/24"
      - "2001:db8:ac00::/48"
    services:
      - service_id: dns
        name: "DNS Servers"
        assets:
          - ip: "203.0.113.10"
        allowed_ports:
          udp: [53]
          tcp: [53]
```

### Fields

| Field | Type | Description |
|-------|------|-------------|
| `customer_id` | string | Unique identifier, at most 255 UTF-8 bytes |
| `name` | string | Display name |
| `prefixes` | list | Owned IP prefixes |
| `services` | list | Services within customer |

Every prefix must be an IPv4 or IPv6 CIDR and every asset `ip` a literal address.
Load and reload reject the whole file on an invalid entry; a failed reload keeps
the previous inventory. Unknown keys are ignored with a warning at startup and
reload and listed by `prefixd --check`; the warning names the full path by
position, such as `customers[0].services[0].allowed_port`, never the value. See
[unknown keys](#unknown-keys).

An address belongs to the customer that lists it as an asset (exact match) first.
Otherwise the customer with the **longest prefix** containing it owns the address,
independent of customer order in the file. Prefixes compare numerically after
truncating host bits, so IPv6 spelling and host bits do not change the owner. A
listed asset keeps its customer, service and interface even when another customer
has a prefix that covers the address.

Startup, reload and `prefixd --check` refuse a network listed by two different
customers (compared after truncating host bits and normalizing IPv6 spelling) and
an asset address listed by two different customers; the error names both
customers and the network or address. Listing the same network or asset address
twice in one customer is allowed.

A whole-network destination (detector prefix event, manual CIDR, scrubber
diversion or extension of a network rule) still needs one customer's prefix to
cover it with no other customer's prefix or asset overlapping it.

### Services

```yaml
services:
  - service_id: web
    name: "Web Servers"
    assets:
      - ip: "203.0.113.20"
        interface: "et-0/0/12"   # optional; see below
      - ip: "203.0.113.21"
    allowed_ports:
      tcp: [80, 443]
```

**Asset fields:**

| Field | Type | Description |
|-------|------|-------------|
| `ip` | string | Asset IPv4 or IPv6 address (exact match) |
| `role` | string | Optional free-form role tag (e.g. `web`, `db`) |
| `interface` | string | Optional router/switch interface name. When present, the interface is attached to the resolved `IpContext` on incoming events and flows into the signal group's `primary_dimensions`. Required if you want interface-only corroborating signals (see [ADR 021](../adr/021-corroborating-signals.md)) to match this asset's groups. |

### Allowed Ports

For automatic UDP/TCP mitigation, `allowed_ports` filters the detector's ports
before [selection and splitting](api.md#destination-ports-and-splitting).
Two nonempty lists with no common port cause a refusal, never an all-ports rule.

If the detector reports no ports, a police rule has no destination-port
restriction. The service list never supplies missing attack ports. This
polices all traffic of the selected protocol to the victim, including
legitimate services. Set the playbook's `require_top_ports: true` to refuse
portless events instead. A UDP/TCP detector discard without destination ports
is refused; prefix TCP police also still requires ports.

An omitted or empty service list leaves reported detector ports unchanged.
UDP floods use `udp`; SYN/ACK floods use `tcp`. ICMP policy and explicit manual
mitigations do not use this intersection. ICMP has no ports, so policy ignores
any that an `icmp_flood` event reports, and `require_top_ports: true` never
selects a playbook for that vector.

These are equality matches: the listed ports are mitigation candidates, not
protected ports. For a DNS service with `udp: [53]`, a detector reporting port 53
can produce a rule matching UDP port 53; this does not mean "UDP except port 53".

```yaml
allowed_ports:
  udp: [53]        # DNS
  tcp: [80, 443]   # HTTP/HTTPS
```

Older inventories can contain `policy_profile` on a customer. It never
affected mitigation decisions. Startup, reload and `prefixd --check` ignore
any value and warn once per file. Delete the line to clear the warning.

---

## playbooks.yaml

Defines mitigation responses per attack vector.

### Basic Structure

```yaml
playbooks:
  - name: udp_flood
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 10000000
        ttl_seconds: 120
```

Use one step per playbook. The controller executes only the first step, so any
later step is accepted and validated but never run.

### Match Criteria

```yaml
match:
  vector: udp_flood        # Attack vector
  scope: host              # host (default) or prefix (ADR 033)
  require_top_ports: false # Optional: match only events that carry top ports
  source: fastnetmon       # Optional: exact detector source
  customer_id: cust_example # Optional: exact inventory customer
  service_id: svc_dns      # Optional: exact inventory service
  min_pps: 500000          # Optional: at least this many packets per second
  min_bps: 5000000000      # Optional: at least this many bits per second
```

Every field you set must match. **The first matching playbook in file order
wins.** There is no priority, and a narrower playbook gets no preference, so
write specific playbooks above general ones.

| Field | Matches |
|-------|---------|
| `source` | The event's source as its [credential](api.md#authentication) grants it: the source an ingest token is bound to, the webhook adapter's name, or the source an Admin claims. Case-sensitive. A source named elsewhere in the body has no effect |
| `customer_id`, `service_id` | The `inventory.yaml` entry for the destination. Customer or service labels a detector sends never match. A destination outside the inventory never matches, nor does an address without a service match `service_id`. A prefix event has a customer but no service, so `scope: prefix` refuses `service_id` |
| `min_pps`, `min_bps` | The event's own `pps` or `bps`, floor included. An event without the value never matches, not even a floor of `0` |

A set field needs a value: `source:` with nothing after it is refused, not
treated as unset. `min_pps` and `min_bps` can be at most 9007199254740991, the
largest safe integer in JavaScript; a larger floor is refused.

Startup, reload, `--check` and `PUT` warn about a `customer_id` or `service_id`
that `inventory.yaml` does not contain, or a service that belongs to another
customer. Such a playbook matches nothing until the inventory has the entry. It
is a warning because you can update the inventory later.

If the selected playbook's action is refused by a guardrail, the event is
refused. prefixd does not try the next playbook, but a
[smaller rule that already works](#keep-a-working-rule-after-a-refusal) can be
renewed. The only fallback is from `udp_amplification` to
[`udp_flood`](#multi-rule-steps-udp-amplification), and the `udp_flood`
playbooks apply their own matchers to the event.

With correlation enabled, the selected playbook's
[overrides](#per-playbook-correlation-overrides) gate the event. If a signal
group passed under one playbook, an event that selects another playbook must
pass that playbook's own gate. Raising thresholds under the same name also
requires a fresh check. Reordering playbooks alone does not invalidate a
pass if the same playbook still wins.

An admitted event for a rule that already exists extends it, even if the event
selects a different playbook. The action, rate and [recorded decision](api.md#get-mitigation)
stay as admitted, and the event's outcome names both playbooks. A different
match, such as other ports, creates another mitigation. Detector unbans and
operator withdrawals never consult playbooks.

An event that does not meet the selected playbook's own gate is not admitted.
It waits for corroboration and never creates a rule. When an attack grows past
a floor into a playbook with stricter thresholds, the police rule it already
earned is renewed while the larger playbook waits, if all of these hold:

- The same source created the rule for the same host and vector at this POP,
  with correlation enabled. The rule is still live, with no unban or withdrawal
  waiting.
- Resolving the event that last extended the rule would still end it. That event
  must be from the same source and have the rule's vector (`udp_flood` and
  `udp_amplification` count as one) or `unknown`, and its unban must not have
  arrived yet. Otherwise no alert owns the rule.
- With only `pps` and `bps` lowered, to the floors of the playbook that created
  the rule or to 0 where it has none, the current playbooks still select that
  playbook first and produce exactly that rule. Other ports, a changed rate or a
  renamed playbook do not.
- That playbook's own gate passes on the evidence in the current signal group.
- The host is not on the safelist.

The renewal uses the TTL, hold and lifetime cap of the rule's own playbook. It
keeps the action and rate, and the [event's reason](api.md#ingest-attack-event)
names both playbooks. Only the playbook that created the rule must be a single
`police` action; the waiting playbook can have any action. A `discard`, a
blackhole, a prefix rule or a multi-rule playbook is never renewed this way, and
neither is a rule another source created or a report that needs more than one
rule because it has more than `guardrails.max_ports` eligible ports. Those rules
can expire during the attack. If one source may be all you get, do not give a
playbook for one customer or for larger attacks a higher `min_sources` or
`confidence_threshold` than the general playbook below it.

The rule still belongs to the alert that last extended it at the smaller size.
If that alert resolves first, its rule is withdrawn, after any unban hold, even
while the larger alert still waits.

A safelist entry that a controller of another POP is adding at the same moment
can miss one renewal.

#### Observe a playbook before enforcing it

`mode: observe` keeps a playbook in the file without letting it act:

```yaml
playbooks:
  - name: udp_flood_tuned
    mode: observe            # enforce (default) or observe
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 2000000
        ttl_seconds: 120
```

Detector events skip an observing playbook as if it were not in the file. It
never creates, extends or renews a rule, uses quota, names a signal group or
meets its corroboration. The next enforced playbook that matches answers
instead. An observing playbook can sit above the one it would replace, and it
doesn't make a later playbook unreachable. Startup, reload, `--check` and `PUT`
refuse two enforced playbooks when the first covers the second. So to enforce a
copy that covers its original, do one of these in the same edit:

- Remove the original.
- Narrow the copy until it no longer covers the original.
- Narrow the original and move it above the copy. Narrowing it where it is
  doesn't help, because the copy still covers it.

To keep the original as an observer after the swap, first save the promoted copy
without the original. Then add the original back above the copy with
`mode: observe` in a second save.

For every ban that policy applies to, prefixd records what each observing
playbook would have done, next to what really happened. Read it with
[`GET /v1/playbooks/observations/rules`](api.md#list-observed-rules). Each
playbook is judged alone, as if only that one were switched to enforce, and
meets the same safelist, TTL, port, prefix and quota checks. For one sample
event, use the [event preview](api.md#preview-an-attack-event). At most eight
playbooks can observe at a time.

`would_apply` means that the rule passed prefixd's checks. It does not prove
that a router would install it or that it would stop an attack. These are not
checked:

- blackhole quotas, and quota that several observed events would use together;
- diversions, the speaker and the routers;
- a pass that a signal group earned earlier. In enforce mode it counts again
  while the [policy that earned it](#correlation) is
  unchanged. Here the group's evidence has to meet the thresholds at every
  event, so repeats can look more refused than they would be;
- for a ban refused before its signal group was read, the other events of that
  group. The event is judged alone;
- a signal group with more than 1,000 signals;
- the smaller rule that enforce mode [keeps](api.md#rule-renewed-after-a-refusal)
  while a larger playbook waits or is refused. The row shows only the larger one;
- an automation pause that begins between two rules of one event;
- whether a rule really ended when an unban was reported. A hold, or another
  report of the same or another source, can keep it.

Recording never changes, delays or refuses a real rule. A ban or unban only adds
a job to a queue in memory. One worker handles the queue on two PostgreSQL
connections outside the main pool (see the [connection budget](#postgresql-connection-budget)). It
compares each playbook with the live rules, quotas and safelist of that moment,
which `checked_at` names, not with those of the decision. The list reads the
records on the same two connections; its login check uses the normal pool, like
every request.

Records can be missing. `prefixd_observations_dropped_total` counts the bans and
unbans lost to a full queue, port lists over 16 KiB, a failed write or a lost
controller fence. A restart
loses what is still queued, usually nothing, and is not counted. An unban whose
commit reply was lost is not marked.

prefixd records nothing for a paused ban, a victim outside the inventory, a
prefix event that [`guardrails`](#guardrails) refuses before any playbook is tried,
or an error it already knows as `5xx`, which the detector sends again. A resend of
a stored event adds nothing. An event that was refused is not stored, so each
resend is a new attempt with its own rows, as is the retry of a stored event that
failed without a rule. Observed rules raise no alert.

prefixd keeps at most 200,000 rows for each POP, and none older than 30 days. The
oldest go first, and `oldest_kept` in the list says how far back it reaches. A row
takes about 1.1 kB with its indexes, up to 2 kB after an unban marked it, so
the table stays below about 400 MB for each POP. There is one row for each rule: a
detector that sends one ban per second to one observing playbook with one rule
adds 86,400 rows, or 100 to 170 MB, per day, and fills the table in a little over
two days. More playbooks and rules multiply that. Nothing else reads the table,
so you can also delete rows yourself at any time.

Before you switch an enforced playbook to observe, check what may answer its
events instead. A playbook below it may discard traffic that this one only
polices, or nothing may match at all. Startup, reload and `--check` warn about
every observing playbook and name what may take over. They compare matchers
only, so a warning can name a playbook that no event reaches. A
[`PUT`](api.md#update-playbooks) that switches a playbook to observe needs a
confirmation when a discard or blackhole playbook may take over. Each save can
move one playbook, and can't change the policy, name or order of enforced ones
at the same time. In a hand edit, reload after each switch too: a reload can't
name a playbook that was also renamed.

Changing the mode does not withdraw rules the playbook already created. They
stay until they expire or are withdrawn. Other events for the same rule can
still extend it.

Changing or removing `mode` needs a reload, not a restart. Without `mode`, a
playbook enforces.

**In the dashboard**, **Playbooks** lists the playbooks in the order they are
tried, each with the attack it answers and what its first step does. Selecting
one shows its conditions, all steps, a link to the reports of that kind of attack
and a search of the rules for it. Neither selects by playbook. Admins can edit,
move and remove a playbook there. Its form has a **Mode** choice: **Observe** or
**Enforce**. A new playbook starts at **Observe** and an existing one keeps its
mode. Every save sends `mode` for every playbook. Operators and Viewers see the
mode but cannot change it. **Settings → System** lists observing playbooks from
health detail. **Add rule** says that the first enforced match wins.

For an observing playbook, the details show **What it would have done** in the
selected time, 7 days by default: how many reports it would have answered, how
many rules it would have added, why rules would have been refused, and the
newest records with their address and report. The counts cover the settings that
observe now. Records under the same name with other settings are listed apart,
because every edit of the policy starts a new count. The page says when there
are no records in that time, when the read failed, when the records are cut off,
and when an older controller keeps none. The
[API reference](api.md) describes the same records.

**Test a report** opens beside the list or the form. Admins can test the draft
or the loaded playbooks; Operators test the loaded ones.

The YAML editor writes `mode` for every loaded playbook. An edited entry
without `mode` shows `Playbook #N: Say mode: enforce or mode: observe.` and
blocks saving, testing the draft, and switching to the Form view. Changing an
observing playbook to `enforce`, or adding a new enforced playbook in YAML,
shows the same new-reports-only notice as the Form.

Switching an enforced playbook to **Observe** is its own save. A controller
that refuses a second switch or a save that also changes another playbook's
policy, name or order returns `400`; the dashboard shows that message as sent
and keeps the draft. Before saving, the dashboard asks the controller to check
the switch (`check_only`) and then opens the one review dialog with the changes
to save, the playbooks that may take over and their actions, whether nothing may
match, and the active rules recorded under the playbook's name with their
expiry. A null rule result says the controller could not check, not zero. When a
discard or blackhole playbook may take over, the operator must tick a
confirmation naming that pair and what it does to traffic: a discard drops the
matching traffic, and a blackhole drops all traffic to the target. The save
sends exactly the checked pairs in `confirm_takeover`. If the controller
answers `409 takeover_unconfirmed`, the dashboard shows the new list and asks
again in the same dialog. Any edit, a check-time conflict, or a new
configuration revision or load closes it and keeps the draft. A check-time
conflict shows the same recovery notice as a save conflict.

Switching an observing playbook to **Enforce** applies to new reports. An
attack already running gets no rule if its detector keeps sending the same
event ID. If the enforced playbook now covers an existing one, the controller
refuses the save and the dashboard shows its message. The sample preview lists
observing playbooks separately and marks a trial `too_large` only when its
rules exceed the 256-rule preview limit; other refusals show their reason.
**Add rule** skips observing playbooks and says when only an observing
playbook matches; it does not prefill from one. It never takes the TTL of a
playbook, which is meant for a rule that a detector keeps extending: the form
starts at 30 minutes, or at the site's limit if that is lower. When a match
changes and no enforced playbook supplies an action, the action must be chosen.
A refresh leaves the fields in place and blocks checks and creation until the vector is
chosen again if prefilled values came from a playbook that no longer matches;
changing the destination or ports clears unedited prefilled fields. A confirmed
save failure stays visible in the workspace, and another attempt checks the
switch again. The correlation settings label observing playbook overrides. A
reload reports the playbooks the file moved to observe, their takeover
consequences, and when the controller says the switch list may be incomplete.

This example gives one customer a higher police rate, adds a blackhole when
FastNetMon reports a very large attack on that customer, and polices everything
else:

```yaml
playbooks:
  - name: fnm_very_large_udp
    match:
      vector: udp_flood
      source: fastnetmon
      customer_id: cust_example
      min_bps: 40000000000
    steps:
      - action: blackhole       # needs blackhole.enabled
        ttl_seconds: 1900       # requires blackhole.max_ttl_seconds >= 1900

  - name: cust_example_udp
    match:
      vector: udp_flood
      customer_id: cust_example
    steps:
      - action: police
        rate_bps: 200000000
        ttl_seconds: 600

  - name: udp_flood_default
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 120
```

**A floor does not change a rule that is already active.** Police and discard
rules with the same match are the same rule. If a small event creates a 5 Mbit/s
rule and a later, larger event selects another `police` or `discard` playbook
with the same match, the rule is extended and keeps its first action and rate.
A blackhole is a separate rule, so the example works for an attack that ramps
up: the large event creates the blackhole next to the police rule. Use a floor
to choose between `police` and `discard`, or between two rates, only when the
first event already reports the size that should decide.

#### Keep a working rule after a refusal

The selected playbook's rule can also be refused outright, such as a portless
`discard`, or a blackhole over its quota. The refusal stays the answer, and no
other playbook is tried. If the ban created and extended nothing, prefixd renews
the smaller police rule that the attack already earned, so it doesn't expire
while the attack goes on. The [conditions for a waiting
playbook](#match-criteria) all apply, with these
differences:

- The refusal must be about the larger rule itself: its action, TTL, lifetime,
  ports, match, quota or creation rate, or a blackhole that is disabled or
  invalid. A safelisted or unowned destination, a denied source or prefix, a
  pause, a conflict with another rule, a shutdown, a lost fence and any server
  error renew nothing. In an event with several rules, every refusal must
  qualify.
- With correlation on, the smaller playbook's gate counts the open signal group,
  the cached corroborating signals and this event, each once. If the group
  or a cached signal ends while prefixd reads them, nothing is renewed.
  An event refused before correlation isn't stored and joins no group.
- With correlation off there is no gate, and the rule may have been created
  without one. The other conditions hold. The rule's last event must still be
  from the same source and not resolved, because that event's unban is what ends
  the rule.
- The rule must match the ports the event reports. If none of them are allowed,
  or the smaller playbook would now produce a rule for other ports, nothing is
  renewed.

The playbooks and correlation settings that decided the ban also decide the
renewal. A change you save meanwhile applies to the next event.

The rule keeps its last event, so an unban that names the larger alert, as
Alertmanager's does, leaves the rule alone. An unban for the host doesn't name an
alert: single and batch events, FastNetMon host unbans and generic webhooks still
withdraw the rule when the larger attack ends.

The answer and the `reject` audit entry name the renewed rule in
[`details.renewed`](api.md#rule-renewed-after-a-refusal). If the renewal would
pass `max_lifetime_seconds`, or fails before the database commits it, the rule
keeps its expiry and the event gets the plain refusal. If the database's reply
to the commit is lost, the answer is also the plain refusal, but the expiry may
have moved. The audit entry then has `renewal_unconfirmed` with the mitigation
ID; check the rule's `expires_at`.

#### Test playbooks before you save them

Run one sample ban through a playbook list that you haven't saved. The result
names the winning playbook, says why the others didn't win, and lists the rules,
rates and TTLs that would follow. Nothing is saved, and nothing is sent to the
speaker or a router. **Policy and current checks only. Ingest checks again:**
quotas, the safelist, existing rules, correlation and the router aren't checked.

A draft gets the same checks as a save, so a draft that a save would refuse is
refused here with the same errors. Try a sample just below each floor as well,
and one for every playbook you moved.

**In the dashboard**, open **Playbooks → Test a report**.

1. Choose **Your draft**, which is exactly what **Save all** or **Apply** would
   send, or **Loaded playbooks**. Operators can't save playbooks, so they test
   the loaded ones. Viewers don't see the panel.
2. Enter the address or network, the detector and the attack. Add rates, ports
   or confidence only if the detector reports them: `0` is a measured value, and
   an empty field is a missing one.
3. Press **Test**. The result says which playbooks it tested, and lists any
   sample ports that the service's [allowed ports](#allowed-ports) leave out. It
   goes out of date when you change the draft or the sample, switch views, save
   or reload. Observing playbooks appear in their own section after the real
   result, headed **Would have answered if enforced**. A trial whose rules
   would take the answer past the 256-rule preview limit is marked **Too
   large**, and the real result stays visible.

**From the command line**, use `prefixdctl events preview` with the Operator role.
Put the sample and the complete list in one file, `request.json`. The playbooks
are JSON, in the shape `GET /v1/config/playbooks` returns:

```json
{
  "event": {
    "source": "fastnetmon",
    "victim_ip": "203.0.113.10",
    "vector": "udp_flood",
    "bps": 5000000000,
    "top_dst_ports": [53]
  },
  "policy": {
    "kind": "draft",
    "playbooks": [
      {
        "name": "large_udp_flood",
        "match": {"vector": "udp_flood", "min_bps": 1000000000},
        "steps": [{"action": "police", "rate_bps": 5000000, "ttl_seconds": 300}]
      }
    ]
  }
}
```

```bash
prefixdctl events preview --file request.json
```

To test the playbooks the controller is running, use `"policy": {"kind": "loaded"}`.
See the [CLI](cli.md#preview-an-event) and [API](api.md#preview-an-attack-event)
references.

#### Playbooks that can never be selected

A playbook is refused when an earlier one matches every event it would match:

```text
playbook[1] ("cust_example_udp") can never be selected: playbook[0] ("udp_flood_default") comes first and matches every event it matches; remove one, move "cust_example_udp" first or narrow "udp_flood_default"
```

The earlier playbook covers the later one when both have the same `vector` and
`scope` and the later one repeats each constraint of the earlier one: the same
exact values, and floors at least as high. Playbooks that only overlap are
accepted without a warning.

Startup, reload, `prefixd --check` and `PUT /v1/config/playbooks` all refuse
an unreachable playbook.

For FlowSpec, the TTL of a playbook's first step must fit the inclusive
`timers.min_ttl_seconds` and `timers.max_ttl_seconds` bounds. If set,
`guardrails.max_lifetime_seconds` also caps the initial TTL. All rules of a
`rules` step share its TTL. Later steps [never run](#step-selection), so
their FlowSpec TTLs are not held to these limits. Blackholes have a separate
`blackhole.max_ttl_seconds` cap.

`--check`, reload and save refuse a conflicting enforced step, even in
dry-run mode. An observing playbook only warns. Startup warns about these
FlowSpec conflicts instead of disabling other playbooks. For a detector
that reports only once, [cover its ban window](../how-to/detectors/fastnetmon.md#cover-the-community-ban-window).

For each source with `reports_end: true`, the first matching enforced
playbook's first step must fit the maximum attack age for each `police` or
`discard` action, including actions in `rules`. This applies even without
correlation and in dry-run. Startup, `--check`, reload and saves of either
playbooks or correlation refuse a longer TTL.
With `amplification.reflector_ports: []`, a step containing `src_ports: from_event`
always falls back to `udp_flood`. The age check skips that entire step.
Equality fits the first request but leaves no time to retry an interrupted
ban, even after a restart. Leave at least the detector's resend interval
between the TTL and the maximum age.
See [Check playbook TTLs for open attacks](../how-to/upgrading.md#check-playbook-ttls-for-open-attacks).

A dashboard save checks the other section's running configuration, so reload
hand-edited files before saving in the dashboard and run `prefixd --check`
before restarting.

Reload, checks and playbook saves also check the limits the next start will use in
`prefixd.yaml` (`timers`, `guardrails`, `amplification` and `blackhole`), and refuse a playbook
the next start would refuse. Failures say whether the running limits or
`after the next restart (prefixd.yaml)` failed; an issue the running limits
already report is not repeated for the next start, and a next-start refusal is
a warning when the running playbooks already have the same issue under those
limits, so playbooks can be repaired one at a time while an unrelated edit is
not blocked. A FlowSpec TTL conflict only warns there, as it does at startup.
When `prefixd.yaml` cannot be read or parsed, the save still succeeds and
returns a warning; reload already requires `prefixd.yaml`.

Startup, reload, `--check` and `PUT` also warn about a `discard` or `blackhole`
playbook that sets no constraint besides `vector` and `scope`, because it
answers an attack of any size. The shipped `icmp_flood_discard` is one. Add
`min_pps` or `min_bps` if small ICMP floods should pass.

They also warn about an enforced `vector: unknown` playbook whose first step is
`discard` or `blackhole`, because it takes a whole address offline on a report
that nothing could classify. Use a `police` step instead, as the shipped
`unknown_conservative` does. A floor or a customer doesn't clear the warning,
because the rule still drops everything. A `discard` with
`require_top_ports: true` doesn't warn: it drops only the reported ports. The
playbook stays allowed. A reload and a `PUT`, also with `check_only`, return
this warning in `warnings`.

Unknown keys at any level of `playbooks.yaml`, such as `match.protocol`,
are refused. At startup the error names the file and the key. A refused reload
keeps the running configuration and returns `422` naming `playbooks.yaml` and
the key.
`PUT /v1/config/playbooks` returns `400` naming the key. See
[unknown playbook keys](../how-to/upgrading.md#unknown-playbook-keys).

### Actions

| Action | Parameters | Description |
|--------|------------|-------------|
| `police` | `rate_bps`, `ttl_seconds` | Rate-limit to N bps |
| `discard` | `ttl_seconds` | Drop all matching traffic |
| `blackhole` | `ttl_seconds` | RTBH host route for the victim; see [blackhole steps](#blackhole-steps) |

### Step Options

| Option | Type | Description |
|--------|------|-------------|
| `rate_bps` | integer | Positive bit rate exactly representable as an `f32` bytes/second traffic rate (police only) |
| `ttl_seconds` | integer | Mitigation duration |
| `require_confidence_at_least` | float | Min confidence for this step; accepted on steps after the first, which do not run |
| `require_persistence_seconds` | integer | Min persistence for this step; accepted on steps after the first, which do not run |

Policing rates are preserved exactly by both speaker backends. Fractional
bytes/second are supported: 1, 7, 8 and 9 bits/second are valid. Missing or zero
police rates, rates that lose wire precision (for example 16,777,217 bits/second),
and a non-null rate on `discard` or `blackhole` are rejected on startup, reload
and playbook edits. Correct the step before reloading; a failed playbook reload keeps the
previous running playbooks.

A `police` action divides `rate_bps` across [destination chunks](api.md#destination-ports-and-splitting).
A `rules` step sets `rate_bps` per rule instead.

A `udp_flood` rule with destination ports matches only the first fragment of a
fragmented UDP datagram: later fragments carry no UDP header, and
[RFC 8955 section 4.2.2.4](https://www.rfc-editor.org/rfc/rfc8955.html#section-4.2.2.4)
never matches a port component against them. prefixd does not add a second
rule for fragments. Where a detector reports port `0` for fragments or unknown
ports, policy removes it before service allowed-port filtering, the eight-port
limit and rule splitting, so `[0]` behaves like no reported destination ports.
Playbook selection sees the same no-ports sample: `[0]` skips playbooks with
`require_top_ports: true` and can select a later, broader playbook, including a
blackhole; `allowed_ports` filters reported ports and does not limit that
portless sample. Set `require_top_ports: true` where a portless report must not
select the playbook, and preview `[0]` for each source and size limit. The
[API reference](api.md#destination-ports-and-splitting) describes the stored
`port_zero_reported` flag.

### Prefix playbooks

A `scope: prefix` playbook handles detector events whose `victim_ip` is a CIDR.
It is never selected for a host event, and a host playbook is never selected for
a prefix event. Prefix playbooks must contain exactly one step. For
`udp_flood`, `syn_flood` and `ack_flood` the step uses `police` or `discard`
(not `blackhole` or `rules`). For `udp_amplification` it is a `rules` step of
source-port police rules (see [reflection prefixes](#reflection-prefixes)).
Other vectors are refused.

A prefix `discard` requires `require_top_ports: true` and at least one
destination port. `syn_flood` and `ack_flood` prefix police also requires
`require_top_ports: true`: those vectors become TCP matches without TCP-flag
filters, so a portless rule would police all TCP to the prefix, and even with a
port it affects all matching TCP to that port. prefixd never installs a bare
destination-prefix discard. The event's destination still has to pass the
normal prefix bounds, whole-prefix inventory ownership and safelist checks.

A `udp_flood` prefix `police` step may omit `require_top_ports`; when the
detector supplies no port, the rule matches UDP only and rate-limits the
covering prefix. This is an explicit exception the project approves (ADR 033),
not an operator-confirmed requirement; set `require_top_ports: true` to require
protocol plus port for UDP as well.

The exception rate-limits legitimate UDP across the whole prefix, including DNS
and QUIC where present: the rule is one shared rate bucket for all UDP to the
prefix. Size `rate_bps` for the prefix's normal aggregate UDP traffic, not a
per-host figure: a `/24` whose hosts together peak at 400 Mb/s of legitimate
UDP needs a rate above that. Where the router allocates the policer (per
interface, line card or system) is router-specific and must be measured during
platform qualification before you rely on it. No router platform is qualified
yet.

[Destination splitting](api.md#destination-ports-and-splitting) also applies
to prefix actions. All prefix checks still apply.

A host rule for an address inside an active prefix rule is more specific and
takes precedence for that host (RFC 8955 §5.1). prefixd admits host and prefix
rules independently and does not reconcile the overlap.

```yaml
playbooks:
  - name: carpet_udp
    match:
      vector: udp_flood
      scope: prefix
      require_top_ports: true
    steps:
      - action: discard
        ttl_seconds: 120
```

#### Reflection prefixes

A `udp_amplification` prefix playbook matches reflection carpet bombing, where
replies from reflector source ports hit random destination ports across the
prefix. Its single step is a `rules` step, and every rule:

- has `src_ports`, either `from_event` or a static list within
  `guardrails.max_ports`;
- uses `action: police` with a `rate_bps`. `discard` is refused at load;
- matches the canonical prefix and UDP, never destination ports, so the
  playbook cannot set `require_top_ports`. `packet_length` may narrow a rule
  behind `guardrails.allow_packet_length_match`; `fragment` is refused.

At prefix scope, `from_event` matches fixed **library groups**, not the exact
reported ports. prefixd sorts
[`amplification.reflector_ports`](#amplification) and splits it into
consecutive groups of `guardrails.max_ports` ports. An event's `top_src_ports`
that are in the library select the groups that contain them, and each selected
group becomes one rule matching all of its ports. With the default 20-port
library and `max_ports: 5` the groups are `[17, 19, 53, 111, 123]`,
`[137, 161, 389, 427, 520]`, `[1434, 1900, 3283, 3702, 5353]` and
`[5683, 10001, 11211, 33848, 37810]`, so a prefix has at most four source-port
rules per playbook rule. A later report that touches the same group extends
its rule, so shifting or spoofed decoy ports cannot fill the prefix budget
with new rules. The tradeoff is that a group polices library ports nobody
reported: a report of 17 and 19 also rate-limits DNS and NTP replies to the
prefix. Choose the library contents, and therefore the groups, with that in
mind. Changing the library or `max_ports` moves the groups; rules for the old
groups run out their TTL.

A static `src_ports` list is used exactly as written. It is not filtered by
the library or regrouped, and it applies to every `udp_amplification` prefix
event that selects the playbook, whatever ports the detector reported.

Each rule is its own mitigation and counts against every quota, including
`quotas.max_active_prefix_per_customer`, which all of a customer's prefixes
share. The group containing the detector's top-ranked port is admitted first,
then the others in rank order. When the budget runs out, the remaining
rules are refused one by one with a `reject_rule` audit entry and
`prefixd_event_rule_quota_rejections_total{quota_type="prefix_customer"}`.

Police is the only action because source ports can be spoofed. An attacker
who sends traffic from source port 53 toward the prefix would turn a discard
into a loss of DNS replies for every address in it. Policing bounds that loss,
but it still rate-limits legitimate replies from those source ports to the
whole prefix while the rule lives: DNS replies from external resolvers, NTP
and any other port in the group. Each group rule is a separate policer at
`rate_bps`, so a reflection attack that touches three groups is allowed up to
three times `rate_bps` in total. Size `rate_bps` for the prefix's normal
aggregate traffic from one group's ports. If that is unacceptable for a port,
remove it from the library or, for a playbook with a static `src_ports` list,
from that list. Safelisting a host inside the prefix is not a
per-host exemption: any safelist overlap refuses every prefix event for that
prefix, which stops all prefix mitigation there.

Known limitation: a port never matches a non-first fragment (RFC 8955
§4.2.2.4), so these rules match only the first fragment of a fragmented reply.
The fragment tail of large responses, such as memcached or CLDAP, passes
unmatched. `fragment` rules are refused at prefix scope.

If no reported source port is in the library for a `from_event` rule, or no
`udp_amplification` prefix playbook exists, the event is handled by the `udp_flood` prefix playbook and
the mitigation's reason records the fallback. Without a `udp_flood` prefix
playbook the event returns `accepted_no_playbook`. No router platform is
qualified for these rules
([ADR 033](../adr/033-detector-prefix-mitigations.md#amendment-reflector-source-port-prefix-rules)).

```yaml
playbooks:
  - name: carpet_reflection
    match:
      vector: udp_amplification
      scope: prefix
    steps:
      - ttl_seconds: 300
        rules:
          - match:
              src_ports: from_event
            action: police
            rate_bps: 200000000   # the prefix's aggregate, not one host's
```

### Step selection

The controller uses the first step of the matching playbook and never runs
later ones. Later steps and `require_confidence_at_least` /
`require_persistence_seconds` remain accepted in the playbook schema, so an
existing file with more than one step still loads and validates unchanged, but
automatic progression to later steps is unavailable. Startup, playbook reload
and `PUT /v1/config/playbooks` log one warning per playbook with more than one
step, naming it, stating that later steps are not executed and saying to remove
them from `playbooks.yaml`. The dashboard playbook editor marks steps after the
first as not executed.

The shipped `configs/playbooks.yaml` gives every playbook exactly one step, so
what it says is what runs. The two-step shape below is accepted configuration,
not an automatic fallback; write one step instead until progression ships:

```yaml
steps:
  - action: police        # Step 1: the only step that runs
    rate_bps: 10000000
    ttl_seconds: 120
  - action: discard       # Later step: accepted, warned about, never run
    ttl_seconds: 300
    require_confidence_at_least: 0.7
```

### Multi-rule steps (UDP amplification)

In a `udp_amplification` playbook, a step may carry `rules` instead of
`action`. Each rule has its own `match` and `action` (and `rate_bps` for
police), and the step's `ttl_seconds` applies to each. Every rule becomes its
own mitigation for UDP to the victim host, linked to the others by
`triggering_event_id`, and is admitted on its own
([ADR 028](../adr/028-amplification-matches.md#4-one-response-several-rules)).

```yaml
playbooks:
  - name: udp_amplification
    match:
      vector: udp_amplification
    steps:
      - ttl_seconds: 300
        rules:
          - match:
              src_ports: from_event       # event ports intersected with the library
            # If 53 is reported, the victim's DNS replies from external
            # resolvers are dropped too until the TTL ends.
            action: discard
          - match:
              fragment: non_first         # needs guardrails.allow_fragment_match
            action: police
            rate_bps: 20000000
```

| Rule `match` key | Value | Notes |
|------------------|-------|-------|
| `src_ports` | `from_event` or a list such as `[11211]` | `from_event` uses the event's `top_src_ports` that are in [`amplification.reflector_ports`](#amplification), sorted and split into rules of at most `guardrails.max_ports` ports. A static list need not be in the library, must not be empty, and must fit `max_ports` |
| `fragment` | `non_first` | Non-first fragments, which carry no ports. Needs `guardrails.allow_fragment_match: true`. Cannot share a rule with `src_ports` |
| `packet_length` | `{min, max}` | Inclusive total IP length. Needs `src_ports` and `guardrails.allow_packet_length_match: true`. `min` must exceed 48, the IPv6 plus UDP headers, because a playbook serves both families |

A rule needs at least one key, and unknown keys are refused. `rules` are valid
only under `vector: udp_amplification`, a step has `action` or `rules` but not
both, and `rate_bps` belongs on each rule. These checks, the guardrail opt-ins
and the selected speaker's capability run on startup, reload and playbook
edits, in dry-run and enforced modes alike. Releases before multi-rule steps
refuse such a playbook, both for the vector and for the step without
`action`.

If a `from_event` rule has no library ports, or no `udp_amplification`
playbook matches, the whole event is handled exactly as `udp_flood`, including
dropping the other rules of the step. The shipped `configs/playbooks.yaml`
carries this playbook, and a static-list `memcached_reflection` variant, as
commented examples: the source-port rule discards and the fragment rule
polices. In the dashboard playbook editor, edit multi-rule steps in the YAML
view (the form view shows them read-only and keeps them unchanged), or edit the
file and reload.

Only a fallback to a `udp_flood` action can [split destination ports](api.md#destination-ports-and-splitting)
here. A `rules` step never multiplies source and destination chunks.

### Fallback

There is no `default_playbook` key; it is refused as an unknown key. Events of
an unknown vector use the playbook that matches `vector: unknown`.

### Example Playbooks

```yaml
playbooks:
  # UDP flood: police
  - name: udp_flood
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 10000000
        ttl_seconds: 120

  # SYN flood: immediate discard
  - name: syn_flood
    match:
      vector: syn_flood
    steps:
      - action: discard
        ttl_seconds: 180

  # ICMP flood: discard (ICMP rarely critical)
  - name: icmp_flood
    match:
      vector: icmp_flood
    steps:
      - action: discard
        ttl_seconds: 300

  # UDP reflection: one rule for the reflector source ports
  - name: udp_amplification
    match:
      vector: udp_amplification
    steps:
      - ttl_seconds: 300
        rules:
          - match:
              src_ports: from_event
            action: discard

  # Conservative fallback
  - name: unknown_conservative
    match:
      vector: unknown
    steps:
      - action: police
        rate_bps: 1000000
        ttl_seconds: 60
```

---

## Alert destination secrets

For per-platform setup, event routing and test alerts, see the
[alerting guide](../how-to/alerting.md).

Each alert secret is given inline or through its `*_env` key, which names an
environment variable. Set one or the other, not both.

| Destination | Secret | Environment key |
|-------------|--------|-----------------|
| `slack`, `discord`, `teams` | `webhook_url` | `webhook_url_env` |
| `telegram` | `bot_token` | `bot_token_env` |
| `pagerduty` | `routing_key` | `routing_key_env` |
| `opsgenie` | `api_key` | `api_key_env` |
| `generic` | `url`, `secret` | `url_env`, `secret_env` |

```yaml
destinations:
  - type: pagerduty
    routing_key_env: PAGERDUTY_ROUTING_KEY
  - type: generic
    url: "https://example.com/webhook"
    secret_env: WEBHOOK_SECRET
```

The variable must be in the controller's own environment. The shipped Compose
stack forwards only `RUST_LOG` and `DATABASE_URL` to the
controller, not other `.env` entries, so add each variable to the controller
service in `docker-compose.override.yml`:

```yaml
services:
  prefixd-rustbgpd:  # or prefixd-gobgp
    environment:
      PAGERDUTY_ROUTING_KEY: ${PAGERDUTY_ROUTING_KEY}
```

Put the value in single quotes in `.env`, as in `WEBHOOK_SECRET='ab$cd'`.
Without them, Compose replaces `$cd` with the value of a variable named `cd`,
usually nothing, and the alert goes out with a wrong secret.

prefixd reads the variable each time it sends an alert and never writes its
value to `alerting.yaml`. Adding or changing a variable needs a controller
restart, not a reload, because the process environment is fixed at start.
Startup and reload refuse a destination whose variable is unset or empty, or
that has neither the secret nor its `*_env` key, naming the key and the variable
but not the value. `GET /v1/config/alerting` shows the variable name beside the
redacted `***` value. Generic `headers` values have no `*_env` form.

Set `*_env` keys in `alerting.yaml` on the controller host. The alerting editor
keeps an existing `*_env` key only for an unchanged destination: same type,
same variable and the same `events_url`, `url`, `chat_id` or `region`. It
refuses a new or changed variable name, or a changed destination, before
reading any variable. Otherwise an administrator could send any variable in the
controller's environment, such as `DATABASE_URL`, to a URL of their choosing.

## Alert destination operations

Every destination type accepts `operations`, a boolean that defaults to
`false`. With `operations: true` the destination receives
`operations.degraded` and `operations.recovered` for the POP's
operational incidents; without it, it receives neither, whatever its `events`
filter. Event filters never select or block these two events, and startup,
reload, `prefixd --check` and the alerting editor refuse either name in the
top-level or a destination's `events` list, naming the key path. A value other
than a boolean is refused when the file is parsed.

```yaml
destinations:
  - type: opsgenie
    api_key_env: OPSGENIE_API_KEY
    events: [mitigation.created, mitigation.withdrawn, mitigation.expired]
    operations: true
```

`GET /v1/config/alerting` shows `"operations": true` on an opted-in destination
and omits the key otherwise. No migration is needed. See
[operational incidents](../how-to/alerting.md#send-operational-incidents) for
payloads, pairing and delivery limits.

## Alert destination URLs

Startup, reload and the alerting configuration editor require HTTPS for
Slack, Discord, Teams, PagerDuty `events_url` and generic webhook URLs.
Startup, reload and the editor also refuse the removed `mitigation.escalated`
event in the top-level `events` list or a destination's `events` list. The
refusal names the key path and says to remove it and list the events to keep,
because clearing a list can widen delivery. Event filters, test alerts and
delivery behavior are described in the
[alerting guide](../how-to/alerting.md#choose-events-per-destination).

Startup and reload check `alerting.yaml` or, without it, the `alerting`
section of `prefixd.yaml`. A refusal names the file and the key but not the
URL. Validation rejects `localhost` and its subdomains,
including absolute names ending in a dot, plus literal private, loopback,
link-local, unspecified, multicast, broadcast and documentation addresses
where applicable. IPv4-mapped
IPv6 literals are checked as their underlying IPv4 addresses. Public IP literals
and domain names remain accepted.

These are URL and literal-address checks, not DNS resolution checks. They do
not prevent a domain from resolving to a local address. Alert deliveries follow
no redirects: a 3xx response fails the delivery, and its error names neither
the configured URL nor the `Location` header, so set each destination to its
final URL. Apply network egress restrictions to alert destinations as needed.

---

## Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `PREFIXD_TOKEN` | API token for prefixdctl | None |
| `PREFIXD_TOKEN_FILE` | File holding prefixdctl's API token, such as `/dev/stdin`; conflicts with `PREFIXD_TOKEN` | None |
| `PREFIXD_API` | API URL for prefixdctl; the Compose controller services set `http://127.0.0.1:8080` | `http://127.0.0.1` |
| `PREFIXD_API_TOKEN` | No longer read. The controller logs a warning naming it, `prefixd --check` prints one, and prefixdctl warns when it is set without `PREFIXD_TOKEN` or `PREFIXD_TOKEN_FILE`; none of them refuses | None |
| `POSTGRES_PASSWORD` | Compose only: the PostgreSQL password, required; `scripts/compose-bootstrap.sh env <profile>` writes one into `.env` | None; Compose refuses to start |
| `COMPOSE_PROFILES` | Compose only: the speaker profile, `rustbgpd` or `gobgp`, so commands without `--profile`, `down` included, act on the controller and speaker; `scripts/compose-bootstrap.sh env <profile>` writes it into `.env`. An explicit `--profile` replaces it for one command, and a value in the shell overrides `.env` | None; plain commands skip the controller and speaker |
| `RUST_LOG` | Complete tracing filter, replacing `log_level`. A blank or invalid value is ignored | `log_level`. Only then do plain `info` and `warn` quiet some [library messages](#observability); `RUST_LOG=info` does not |
| `DATABASE_URL` | PostgreSQL connection | Config value |

### Using Environment Variables in Config

prefixd does not expand `${VAR}` placeholders. Keys ending in `_env` name an
environment variable instead, such as `bgp.rustbgpd.bearer_token_env` and the
[alert destination secrets](#alert-destination-secrets). `DATABASE_URL`
overrides `storage.connection_string`.

```yaml
bgp:
  rustbgpd:
    bearer_token_env: "PREFIXD_RUSTBGPD_TOKEN"
```

Startup, reload and `prefixd --check` reject a string written entirely as
`${...}` in `prefixd.yaml` or `alerting.yaml`, naming its key. A value that
only contains `${`, such as `pa${ss`, loads as written. When `alerting.yaml`
replaces inline alerting, only the replacement gets destination, placeholder
and environment-variable checks. The whole `prefixd.yaml` must still parse
and must not contain removed keys or events.

---

## Protection loss

For new detector host rules, count addresses in customer prefixes and service
assets, including assets outside prefixes. Count overlaps once and exclude
stored safelist entries. These numbers say nothing about installed rules.

A reload needs confirmation if it empties inventory or, in either IPv4 or
IPv6, removes at least 10% of eligible addresses or all eligible addresses of
at least 10% of previously eligible customers. Count a customer as removed
only when none of its eligible addresses remain anywhere in that family.
Count additions in reverse. Changing a customer's `customer_id` does not count
as loss, but it affects [live rules](#changing-a-customer-id).
Moving a /24 to a disjoint /24 loses 256 addresses and adds 256.

Non-host safelist additions also use those thresholds. Removing even one
customer's last eligible address in a family requires review, as does
covering a whole declared prefix or all assets of an asset-only customer.

Review [broad safelist additions](api.md#add-to-safelist) and
[reloads](api.md#reload-configuration) in the dashboard or with `prefixdctl`.
Scripts must check for refusal. There is no SIGHUP reload. Several small
changes can pass without a prompt. Unchanged addresses can still have the
wrong owner or policy.

`prefixd --check` uses only `safelist.prefixes`. Startup and authenticated
health detail use stored rows, including earlier imports. An empty inventory
or a customer with every address in one family exempt produces a warning,
not a startup refusal. Reload does not import configured entries. Review
those changes before restarting, even after confirming a reload.

### Changing a customer ID

Every rule keeps the `customer_id` it was created with. If a reload or restart
gives the same prefixes to a customer with another ID:

- The next full reconciliation pass withdraws enforced rules for networks, if
  the speaker's rules can be read. Their addresses have no rule until a detector
  sends a new ban, also for the same attack, or a person creates one.
- Rules for single addresses stay until their current `expires_at`. They are
  not renewed, and an operator extension of a FlowSpec rule that could otherwise
  be extended is refused with `409 conflict_ownership_changed`. A new ban with
  the same match still extends them within the usual limits if its TTL ends later
  than the current deadline.

This happens without a prompt. Change IDs when the customer has no live rule.
Changing only `name` affects no rule.

## Hot Reload

`POST /v1/config/reload` reloads exactly these sections, all or nothing:

- `inventory.yaml`
- `playbooks.yaml`, validated against the running settings and speaker
- correlation, from `correlation.yaml` or, without it, the inline `correlation`
  section of `prefixd.yaml`
- alerting, from `alerting.yaml`; without it, reload compares inline `alerting`
  in `prefixd.yaml` with the running copy

Reload requires `prefixd.yaml`, `inventory.yaml` and `playbooks.yaml`, just
like startup. Only `alerting.yaml` and `correlation.yaml` may be absent. A
missing directory, dangling symlink or unreadable file stops reload.
The error names the file and every running section stays
unchanged. When `correlation.yaml` replaces inline correlation, reload checks
inline fields but does not look up unused adapter secrets. Without
`alerting.yaml`, equal inline alerting adopts the `prefixd.yaml` revision and
source so saves keep working; different inline alerting keeps the running copy,
reports the `alerting` keys in `restart_required`, and makes alerting saves
return `409 conflict_config_revision` with `details.reason: "restart_required"`.
Adding `alerting.yaml` and reloading, or restarting the controller, recovers.
Deleting `alerting.yaml` and reloading follows the same rule, so it never
leaves alerting pointing at a missing file. Every other `prefixd.yaml` key is
read only at startup; the response's `restart_required` lists the ones that
differ from the running settings. Reload still refuses inline `alerting` that
the next startup would refuse.

- After the import, only the stored safelist decides about rules.
  Each process adds `safelist.prefixes` the first time it holds the controller
  fence, before accepting bans or reconciling. A standby waits until takeover.
  It skips prefixes deleted since it started, even if they remain in the
  file. Reconnecting does not repeat the import. For permanent removal,
  delete the stored entry with `DELETE /v1/safelist/{prefix}` and remove it
  from every controller's file before restarting. With blackholes enabled,
  startup requires at least one configured or stored entry.
  If an import fails, check the log's `cause` and PostgreSQL `sqlstate`
  (when available).
- Before changing `pop`, the BGP speaker target or `mode`, follow the
  [upgrade guide](../how-to/upgrading.md#speaker-ownership-upgrade).
- `restart_required` compares file contents only; it does not detect changed
  environment-variable overrides such as `DATABASE_URL` or token values.

A file that fails to load or validate returns 422 with an error naming it. Loader
detail is included for `inventory.yaml` and `playbooks.yaml` only; for other
files, which can hold secrets, see the controller log. For `prefixd.yaml`,
`correlation.yaml`, `alerting.yaml` and `inventory.yaml`, a YAML parse error in
the log or at startup gives the key path, line, column and what was expected,
never the value, for example `prefixd.yaml: mode: unknown variant, expected one
of dry-run, enforced at line 2 column 7`. Key text stops at its first `:`.
Validation that runs after parsing has no line or column; its messages name the
keys they check and may name non-secret identifiers, such as a VPN scope or
adapter name.

```bash
# CLI
prefixdctl reload

# API
curl -X POST http://localhost/v1/config/reload
```

### Editing through the API

Only `playbooks.yaml`, `alerting.yaml` and `correlation.yaml` have API `PUT`
routes; inventory is read-only through the API and changes with reload or a
restart. Each editable section's `GET` returns an opaque `revision`, and its
`PUT` requires that value in the JSON body (for correlation, beside the
`config` object). The revision is keyed HMAC-SHA256 over the section name,
whether the source is inline `prefixd.yaml` or standalone, and the exact source
bytes that produced the running copy, including alerting's inline secrets. It
is not a plain file hash; the same bytes in inline and standalone files have
different revisions. The process-local key is random at startup, so every
revision changes on restart, while a save that writes identical bytes keeps
the same revision. Inline correlation also falls back to `prefixd.yaml` when
`correlation.yaml` is absent.

A missing revision is refused with `400`; a mismatch with the running copy or
with a hand-edited file that has not been reloaded is refused with `409
conflict_config_revision` and `details.reason` (`version_changed`,
`file_changed` or `restart_required`), and nothing is written, published or
audited. The refusal never returns the current revision or secrets. A disk
read failure during the check (missing, unreadable, not a regular file or
larger than 4 MiB) is a `500`, never "unchanged". A serialized save over 4 MiB
is a `400 validation_failed` before any backup or temporary file is written.

Alerting `***` sentinels are merged after the revision matches and before
validation, so the new revision describes the merged file. Saves create a
`0600` temporary file, preserve an existing file's mode before the atomic
rename, keep a new file at `0600`, replace a `.bak` copy through a private
temporary file without a wider mode, and remove the temporary file on failure.
A save makes the controller's user the file owner and its primary group the
group owner unless the directory is setgid. API writes and reload are
serialized, but an external editor can still write between the check and the
atomic rename and be overwritten; use the API or a revision-aware editor when
concurrent edits matter. See
[configuration revisions](api.md#configuration-revisions) and
[keeping configuration file access](../how-to/upgrading.md#keep-configuration-file-access-after-upgrading).

---

## Validation

`prefixd --check` loads and validates the configuration directory and
exits without connecting to PostgreSQL or the speaker:

```bash
prefixd --check --config /etc/prefixd
```

It reads `prefixd.yaml`, `inventory.yaml` and `playbooks.yaml`, plus
`correlation.yaml` and `alerting.yaml` when present, through the loader startup
uses. It then runs the checks startup makes before it opens the database, which
startup also runs at that point:

- YAML parsing, removed keys, `${VAR}` placeholders, alerting destinations and
  secrets, VPN scopes, auth transport, blackhole and amplification limits,
  scrubber profiles, guardrails, quotas and correlation settings.
- The database URL, from `DATABASE_URL` or `storage.connection_string`: present
  and a valid PostgreSQL URL. The error never repeats the URL.
- The `http.tls` certificate, key and (for mTLS) CA files: readable, parseable
  and matching.
- The speaker endpoint: the `bgp.rustbgpd` section for the rustbgpd backend, a
  nonempty `bgp.gobgp_grpc` without userinfo or a path for GoBGP, and the
  rustbgpd transport rules (plaintext only to a literal loopback address, a set
  `bearer_token_env`, no TLS options on a Unix socket, a client certificate only
  with its key, readable TLS files). With `https://`, `ca_cert_path` and the
  client certificate file must each hold at least one valid certificate, and
  without `ca_cert_path` at least one system CA certificate must load.
- Scrubber readiness credentials (`readiness_token_env`) and the readiness CA
  file. With scrubbers enabled, it also builds the readiness HTTP client. If no
  system CA certificate loads, that fails unless `readiness_ca_cert` is valid.
- The playbook checks against settings: match opt-ins, `max_ports`, blackhole
  enablement and TTL cap, and VPN default scope. They assume a speaker that
  supports every FlowSpec match component and the injection lease.

Configuration text that can reach PostgreSQL or a mitigation reason refuses
NUL at load, reload, `prefixd --check`, configuration saves and event preview
drafts. This includes `pop`, the OIDC issuer, inventory `customer_id`, service
`service_id` and `name`, asset `interface`, playbook `name`, match `source`,
`customer_id` and `service_id`, webhook adapter `source_id_prefix`, and
scrubber profile `id`, `revision`, `scope`, `policy_binding`,
`qualification_receipt` and `return_leg.policy_binding`. Playbook-name errors
name the playbook position, never the value. Alerting destination text and
other correlation fields stay only in their YAML files and outbound requests,
so they are not refused for NUL.

`pop` and inventory `customer_id` are limited to 255 UTF-8 bytes, because
PostgreSQL indexes them and refuses an index entry over about 2,700 bytes. Startup,
reload and `prefixd --check` refuse a longer one. The error names the field and the
position of the customer, not the value.

Each error is printed to stderr on its own line with the full path of the file
it came from, and the exit code is 1. A clean run prints a one-line summary and
exits 0. It also prints one `open attacks:` line per source with the effective
[setting and ages](#open-attacks). The playbook warnings startup logs are printed to stderr too: for
unreachable `scope: prefix` playbooks, steps after the first that are not
executed, `discard` or `blackhole` playbooks without any constraint or for
`vector: unknown`, and customers or services missing from the inventory. So are
[transit provider](#transit-providers) prefixes outside the inventory and
transit providers with auth mode `none`. They do not change the exit code. Errors use startup's redacted
text, so a secret is never echoed. A
command-line usage error, such as `--check` combined with
`--adopt-legacy-speaker`, exits 2.

Checks that need a speaker, database or listener are skipped and named in the
output:

- the speaker connection, daemon version and rustbgpd Unix socket ownership;
- the playbook checks against the speaker's actual FlowSpec match and
  blackhole-lease capabilities;
- blackhole, VPN scope and injection-lease support checks against the speaker;
- scrubber readiness probes and outstanding diversions;
- the database connection, registration, fencing and migrations;
- `blackhole.upstreams` markers against active blackholes and blackholes
  awaiting withdrawal;
- binding the HTTP listen address.

A passing check therefore does not promise that startup succeeds, only that it
gets past every configuration check it can make without those counterparts.

A refused configuration is not a slow failure. Leased FlowSpec is on in the
shipped rustbgpd configuration, so a controller that refuses to start leaves the
speaker to withdraw the rules when the last lease lapses, about
`blackhole.lease_seconds` (60 by default) after the restart began. With Compose,
check the image against the deployment's config volume. The parentheses keep
`PREFIXD_IMAGE` set only for this check:

```bash
(
  export PREFIXD_IMAGE=ghcr.io/lance0/prefixd:0.32.0
  docker compose --profile rustbgpd run --rm --no-deps prefixd-rustbgpd --check
)
```

The check changes nothing. To upgrade, continue with the steps for your target
release in the [upgrade guide](../how-to/upgrading.md#v0311--0320).
Do not start the new image early. Startup applies database migrations. From
0.31.1, stop every controller that shares the database and take a final backup
first: migrations 040 to 046 are one-way.

For a configuration change on the **running release only**, keep
`PREFIXD_IMAGE` set to that release. Use the same Compose files and image
pins as the running stack. This recreates only the controller to read the
edited file, leaving the speaker and database running:

```bash
docker compose --profile rustbgpd up -d --no-build --force-recreate --no-deps prefixd-rustbgpd
```

For GoBGP, use `--profile gobgp` and `prefixd-gobgp` in both commands.
That service mounts `configs/prefixd-gobgp.yaml` instead of `configs/prefixd.yaml`.
It shares the network of `gobgp-net` (`network_mode: service:gobgp-net`), so
`gobgp-net` must be running for both commands, even though `--check` does not
connect to it. Both commands use `--no-deps` to skip PostgreSQL, the speaker
and the config-volume init step. `docker compose run` supplies the service
environment, including `DATABASE_URL`.

Errors name the file and the key they refuse, for example:

- `failed to load /etc/prefixd/prefixd.yaml: configuration error: blackhole.lease_seconds must be 5..=3600, got 2`
- `failed to load /etc/prefixd/prefixd.yaml: configuration error: amplification.reflector_ports: port 53 is listed twice`
- `failed to load /etc/prefixd/prefixd.yaml: configuration error: blackhole.communities has 65 entries; the maximum is 64, which leaves room in one BGP UPDATE for export policy`
- `failed to load /etc/prefixd/inventory.yaml: configuration error: inventory customer acme: invalid prefix "203.0.113.0/33"`
- `failed to load /etc/prefixd/prefixd.yaml: mode: unknown variant, expected one of dry-run, enforced at line 2 column 7`
- ``failed to load /etc/prefixd/prefixd.yaml: `http.auth.mode: bearer` was removed in 0.28.0: set `credentials` and use API tokens; see docs/how-to/upgrading.md#source-bound-ingest-tokens``
- `/etc/prefixd/playbooks.yaml: configuration error: playbook "bh" has a blackhole step, but blackhole.enabled is false`

### Unknown keys

A key the loader does not recognize, such as `guardrails.max_port` or a key
from another release, is ignored outside the strict sections listed below.
`--check` prints one line per ignored key:

```text
/etc/prefixd/prefixd.yaml: unknown key `guardrails.max_port`; ignored
```

Startup and [reload](#hot-reload-1) log a warning for each, `unknown
configuration key ignored`, with the file's full
path in the `file` field and the key path in the `key` field.

Correct or remove each ignored key. Alert destination keys are reported under
`alerting.destinations[N]`, from `alerting.yaml` or the inline `alerting`
section, so a `chanel:` typo cannot be mistaken for configuration. Webhook
adapter `auth` and `transforms` keys are reported the same way, such as
`webhook_adapters[0].auth.heder`. A key is cut at its first character that no
configuration key uses, so a flow-style typo such as `{token_env:SECRET}`
reports `token_env` and never the text after it. This covers `prefixd.yaml`,
`correlation.yaml`, `alerting.yaml` and `inventory.yaml`. Inventory keys are
named by position, for example
`customers[0].services[0].allowed_port`; only key paths are reported, never
values.

These sections already reject unknown keys, which stops startup instead of
warning: the keys directly under `bgp` (not those inside `bgp.rustbgpd` or a
`bgp.neighbors` entry, which warn), each `bgp.vpn_scopes` entry, a
`bgp.default_scope` written as per-family names, `observability`, `blackhole`,
`amplification` and each `amplification.reflector_ports` entry, `shutdown`,
`scrubber`, each `scrubber.profiles` entry and its `return_leg`, and
`playbooks.yaml`. Only key paths are reported, never values.

Configuration API edits count UTF-8 bytes: playbook names allow up to 128 bytes
and contain no NUL; Slack, Discord and Teams `webhook_url`, PagerDuty
`events_url` and generic `url` allow up to 1,024 bytes; Telegram `chat_id`
allows up to 64 bytes. Playbook edit TTLs must be 1–86,400 seconds.

A startup failure names the file, such as `failed to load
/etc/prefixd/inventory.yaml`, followed by the reason, one line per error. YAML
parse errors give the key path, line and column, as described under
[Hot Reload](#hot-reload-1). Checks that run after parsing name the key they
refuse, as in the examples above.

## Scrubber profiles

`scrubber.enabled` defaults to `false`; `scrubber.profiles` defaults to an empty
list. An enabled configuration requires rustbgpd and at least one profile.
Profiles freeze their revision, owned destinations, same-family targets, ingress
peer set, policy binding and qualification reference into each admission. At
most 32 profiles are configured, with at most 1,000 outstanding diversions per
POP. Each profile has nonzero active and creation-rate caps and a maximum
lifetime of 5–3,600 seconds, further constrained by existing guardrails.

Readiness uses a configuration-owned HTTPS URL and bearer-token environment
variable. `scrubber.readiness_ca_cert` optionally adds a PEM trust anchor.
Profiles start unarmed. Their configuration requires restart, and outstanding
intent prevents retargeting, removal, disabling or mode changes until drained.
See the [profile example and readiness schema](../how-to/scrubber-diversion.md).

A global IP-target profile may add an optional `return_leg`, the symmetric
return rule of
[ADR 030](../adr/030-scrubber-diversion.md#amendment-symmetric-return-leg). It
is refused on VPN-scoped and redirect-to-VRF profiles and is part of the frozen
profile snapshot: startup refuses adding, removing or changing it while the
profile has outstanding diversion. Give the profile a new `revision` with the
change so readiness reports and admissions name the new qualification; prefixd
does not compare revisions across restarts.

| Field | Required | Meaning |
| --- | --- | --- |
| `router_peers` | yes | 1–64 routers that receive return-leg rules, validated like the inbound list; the two lists may overlap |
| `policy_binding` | yes | Speaker export policy revision for the return leg, 1–256 bytes; the monitor echoes it |
| `export_community` | yes | Canonical standard community `ASN:VALUE` outside `0:x` and `65535:x`, attached to every return-leg rule; unique across profiles and different from every `blackhole.communities` entry |
| `tcp_flags` | no | Only `syn_ack`; omitted, the return leg matches all of the victim's TCP from the mirrored ports |

The return leg uses the profile's target, owner, readiness and latch. A pair
counts as two rules against `max_active` and the customer, POP and global
quotas, so a profile with `return_leg` needs `max_active` of at least 2;
creation rate counts one admission.

## VPN FlowSpec scopes

`bgp.vpn_scopes` maps names to `family` (`ipv4` or `ipv6`), `rd`, and 1 to 32
`route_targets`. Names resolve to immutable snapshots at admission; global is
reserved. `bgp.default_scope` is `global` by default, a named scope for one AFI,
or an explicit `{ipv4: NAME, ipv6: NAME}` mapping. A family mismatch fails closed.
Scope settings require restart and draining outstanding intent before RD/RT
changes. GoBGP refuses configured VPN scope before connecting.

The 32-target cap keeps every VPN FlowSpec rule well inside one 4,096-octet
BGP message. The worst case, counted as for a blackhole, is a guarded VPN
diversion to an IPv6 target:

| Part | Octets |
| --- | --- |
| Message header, withdrawn routes length, path attribute length | 19 + 2 + 2 = 23 |
| `ORIGIN` | 3 + 1 = 4 |
| `AS_PATH` and `AS4_PATH`, each with one prepended 4-octet AS | 9 + 9 = 18 |
| `LOCAL_PREF` and `MED` | 7 + 7 = 14 |
| `MP_REACH_NLRI`: AFI, SAFI, a 32-octet next hop, an Add-Path identifier and the NLRI: its length, the RD and the largest IPv6 match prefixd admits (both `/128` prefixes, UDP, eight destination and eight source ports, and a packet length range) | 3 + 41 + 107 = 151 |
| `EXTENDED_COMMUNITIES`: 32 scope route targets | 4 + 32 × 8 = 260 |
| IPv6 address-specific extended communities: the IPv6 redirect (RFC 5701) | 3 + 20 = 23 |
| **Total** | **493** |

An ordinary rule's action or a VRF redirect is one 8-octet extended community
instead of the IPv6 redirect, for 478 octets. A scrubber return leg's export
community appears only on a global rule, which has no RD or route targets.
The error names `bgp.vpn_scopes.NAME.route_targets`, its count and the cap.

A scope that 0.28.0 accepted with more than 32 targets must be drained before
its list is shortened. Rules recorded with the long list keep it, and startup
refuses a live rule whose recorded route targets differ from its configured
scope. `prefixd --check` does not read the database, so it cannot see those
rules, and 0.29.0 refuses only after migration 027 has run. The upgrade guide's
[pre-upgrade query](../how-to/upgrading.md#1-check-before-you-upgrade) lists
every such rule while 0.28.0 still serves.

The [VPN procedure](../how-to/vpn-flowspec.md) documents source-only opt-in,
family-specific source prefix floors, short TTL and independent quota fields,
plus the [TRANSIT BGP example](../../configs/vpn-scopes.yaml.example).

A scrubber profile's optional `scope` selects the named VPN scope; omission is
global. Use separate profiles for IPv4 and IPv6 scope names. Settings fail to
load when a profile names an unknown scope, when its destinations or IP target
use another address family than the scope, or when its `redirect_route_target`
equals one of the scope's `route_targets`. Scope changes need
a drained lifecycle and matching readiness/policy qualification before re-arm.
