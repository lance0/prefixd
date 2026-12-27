# Speaker backends

prefixd owns mitigation policy, guardrails, and desired state. The selected BGP
daemon owns peer sessions and protocol distribution. rustbgpd is the preferred
integration target and the standard build/profile choice; GoBGP remains an
explicit choice in the same binary.

## Current boundary

`FlowSpecAnnouncer` remains the selected `Arc<dyn FlowSpecAnnouncer>` facade.
Its required `FlowSpecWriter` contract provides announce/upsert and idempotent
withdraw: repeating a request after an ambiguous response must be safe.
`reader()` optionally exposes `FlowSpecReader`; `peer_observer()` optionally
exposes `PeerObserver`. Availability is derived from these accessors. All three
current adapters provide both observers.

Without a reader, reconciliation still loads the strict complete desired
inventory and updates status gauges, but performs no announcement repairs.
Independent TTL and pending-withdrawal cleanup continue. A supported reader
failure fails the pass and increments the run error counter; it never becomes
an empty inventory. Unsupported peer observation skips peer metric updates;
a failed observation also retains the last successful metric values.

`blackhole()` optionally exposes `BlackholeSpeaker` for unicast RTBH host routes
([ADR 027](../adr/027-blackhole-mitigations.md)): upsert, idempotent delete and
complete read-back of retained local intent for both families. Only rustbgpd
provides it. It injects with unleased `AddPath` (ORIGIN IGP, empty AS_PATH,
`path_id` 0, BLACKHOLE `65535:666` plus the route's communities), or with
`AddLeasedPath` for a route recorded under an injection owner. It never sends
one after the other fails. Each add logs rustbgpd's outcome (`created`,
`replaced`, `unchanged`, or `unknown` when the daemon reports none) and
records it in an `announce` audit entry unless it is `unchanged`. It deletes with `DeletePath` passing the
recorded owner, `allow_missing` and never `override_owner`: `DELETED` and
`NOT_PRESENT` are success, while `NOT_FOUND`, an unreported outcome and
`FAILED_PRECONDITION` (another owner, or none, holds the key) are errors, and
reads `ListReceivedRoutes(neighbor 0.0.0.0)` for each unicast family to the
last page. Both the full inventory and the exact-prefix check request 100
routes per page and never restart a failed walk. Before rustbgpd 0.86.0,
an UPDATE from any peer could abort this read. Since 0.86.0, the fence for
one peer covers changes to that peer's routes, a session reset, and the
start or end of startup selection release for a family shown in the reply.
For `0.0.0.0`, unrelated peers' UPDATEs no longer break the walk.
Each page sets `accept_releasing`, so a startup selection release
after a rustbgpd restart does not hold the read; injected routes are not part
of that release, and the reported release state is ignored. Each route carries its `injection_owner`, so a desired route
matches only a row held by its recorded owner. A leased row with
`lease_remaining_ms` 0 is reported as expired, not retained, and a row whose
owner, generation and remaining time are not all set or all unset fails the
read.
The read returns prefixd-shaped blackholes separately from unrecognized local
routes. An unrecognized route is well formed but not prefixd-shaped, for
example another tool's injection, a nonzero `path_id`, a missing BLACKHOLE or
extra path attributes. It carries its prefix and a reason, so callers can report
it without touching it. `ABORTED` mid-walk, a changed page version, any other
error or a malformed row fails the whole read. A malformed row has a non-local
peer, an unparseable prefix, next hop or large community, host bits or a
family mismatch. GoBGP returns `None`, which is unsupported rather than empty.
The controller uses it for the
[blackhole lifecycle](#blackhole-lifecycle-and-reconciliation).

`match_support()` reports which [source-prefix](../adr/031-source-prefix-matches.md)
and [amplification](../adr/028-amplification-matches.md) components the adapter
encodes: a same-family source CIDR (type 2), UDP
source ports (type 6), a non-first
fragment (type 12, bit `0x02` with the match bit), one packet-length range
(type 10), TCP flags (type 9), and exact ICMP type and code values (types 7 and
8). The default is none. rustbgpd, GoBGP and the mock report all seven in both
families. TCP flags encode as ANDed bitmask terms
with the match bit: one term for the `set` flags when there are any, then one
negated single-bit term per `not_set` flag in bit order. rustbgpd renders them,
for example, as `0x0002/match & !0x0010/match`. ICMP type and code encode as one
exact one-byte equality term each, in ascending type order; rustbgpd injects
`=N` and reads back `==N`, while GoBGP injects one `0x01` item and reads back
one item with `op & !0x30 == 0x81`. rustbgpd v0.88.0 and v0.90.3 both accept
types 7 and 8, and GoBGP 4.10.0 exposes the generic component and its read-back
operator. The decoders reject ranges, inequality,
lists, multiple items, values over 255 and duplicate or unordered components
instead of treating another form as an empty result. Before any speaker RPC, and before persistence in dry-run
and enforced modes, the controller refuses a rule with a component the
selected speaker does not encode. It never drops the component, because that
would widen the rule. Both adapters emit components in ascending type order and
decode only the forms they emit: any other operator, term or bit fails the
whole read. IPv6 source prefixes support offset zero only; a nonzero offset
fails the inventory read. Manual requests can select a source CIDR behind
`guardrails.allow_src_prefix_match`; ICMP type and code behind
`guardrails.allow_icmp_type_code_match`; playbooks and detectors do not select
either ICMP field. Source
prefixes alone have no UDP restriction. Existing amplification rules keep
their UDP invariants.

Health detail adds `speaker.backend` and availability booleans under
`speaker.capabilities`: `rule_reader`, `peer_observer`, `daemon_health`,
`blackhole`, `blackhole_lease`, `blackhole_export`, `flowspec_export` and the `flowspec_match`
object (`source_prefix`, `source_ports`, `icmp_type`, `icmp_code`, `fragment`,
`packet_length`, `tcp_flags`). The export
booleans are true when the adapter reads per-peer [export evidence](#export-evidence)
for that kind, which only rustbgpd does. `blackhole_lease` reports backend
support, even when leases are disabled. It is false for GoBGP. The legacy
`gobgp` component reports `unsupported` without an error when peer observation
is absent, `error` when it fails, and `connected` when it succeeds (even with
zero peers).
`bgp_sessions` remains the same peer-name/state map. Health detail also adds
`router_sessions` from that same fresh bounded peer read (`GUARDED_RPC_DEADLINE`
= 3 s, concurrent with the other post-auth reads inside the 5 s request
deadline; health does not perform a second peer RPC for it). It reports `status`
`observed`, `no_peers`, `unknown` or `error`, configured/disabled/established
counts (absent for `unknown`/`error`), and a sorted bounded `down` list of
enabled peers that are not Established or are held down with their state and
optional description.

`router_sessions.admin_state` covers every key in `bgp_sessions`, even
when the `down` list reaches its cap. An empty successful read returns `{}`;
an unsupported or failed read omits the map. Doctor uses the same
[administrative states](api.md#health-detail-authenticated) on `peer` checks.
The dashboard distinguishes disabled peers from latched peers.
`prefixd_bgp_session_up` still reports only the FSM, without an admin label.

rustbgpd decodes `NeighborState.admin_state` and
`NeighborConfig.description`/`uptime_seconds`; `OPERATOR_DISABLED` and
`CONFIG_ADMIN_DOWN` appear as `operator_disabled` and `config_admin_down`.
Both are administratively disabled, while `MAX_PREFIX_LATCHED`
and `SESSION_CRASH_LATCHED` are enabled down states named in `down.state`, even
while the FSM reports Established. GoBGP decodes
`PeerConf.admin_down`/`PeerState.admin_state` (`ADMIN_STATE_DOWN` is disabled;
`ADMIN_STATE_PFX_CT` is down as `pfx_ct`), description and `TimersState.uptime`.
A configured peer that never came up is a normal non-Established row; there is
no separate never-up flag. Missing optional
observation alone does not make overall health degraded; `unknown`, `error` and
`no_peers` are distinct states. Health does not read the global RIB. Health
detail reports local support for each configured VPN family under
[`speaker.vpn_families`](api.md#vpn-flowspec-admission).
Rust's authenticated `GetHealth` supplies `speaker.daemon` version, process
uptime, readiness and successful observation time. Missing version remains null;
zero uptime is valid. Unsupported GoBGP process metadata and failed probes have
no invented values. The dashboard labels controller metadata separately and
records successful browser receipt on a monotonic clock separately from server observation time and
marks cached health older than three five-second poll intervals stale for every
backend, hiding cached healthy peer badges. Server/browser clock skew does not
determine freshness. Fetch errors hide cached observations. CLI status
also labels daemon metadata explicitly. Uptime is an observation, not a unique
boot identifier or a restart/replay trigger.

These fields describe API availability and peer observation, not announcement,
export, or enforcement confirmation. Export is reported separately under
`speaker.blackhole_exports` and `speaker.flowspec_exports`.

`prefixdctl peers` fails explicitly on unsupported or failed peer observation;
successful JSON remains the peer map. Status and dashboard clients tolerate older
health responses without `speaker` metadata. The dashboard distinguishes
unsupported observation, observation errors, and a successful empty peer list.

[`prefixdctl speaker list-routes`](cli.md#speaker-routes) reads the
[local FlowSpec inventory API](api.md#local-flowspec-inventory) directly, without
depending on peer or daemon health. It lists both families, including untracked
local rules, with backend and observation scope: retained injection intent for
rustbgpd, accepted local RIB after import policy for GoBGP, or adapter read-back
for mock/custom speakers. Unicast routes and blackholes are excluded. Unsupported
observation, a failed or partial read, and a successful empty inventory remain
distinct. Read-only access works in dry-run and standby; it does not establish
export or enforcement.

| Backend | Runtime selection | Read-back / peers | Status |
|---------|-------------------|-------------------|--------|
| rustbgpd | `backend: rustbgpd` (default without `gobgp_grpc`) | Retained local intent / neighbor states | Primary profile; released controller qualification below |
| GoBGP | `backend: gobgp` | Accepted local RIB / neighbor states | Selectable profile |
| Mock | `mock` | In-memory / synthetic | Automated testing only |
| Generic HTTP shim | Planned | Capability-dependent | Requires durable announcement ledger |
| ExaBGP or another daemon | Planned adapter or shim | Must be verified | No support or interoperability claim yet |

FRR, BIRD, and OpenBGPD are not selectable backends today. A router accepting a
FlowSpec route is distinct from a daemon exposing the origination/control API
prefixd needs. Each proposed adapter needs that evidence before implementation.

## Persistent target ownership

Before constructing a speaker client, startup registers or validates one
credential-free target identity for the configured POP. Each target may belong to
only one POP in that database. Lifecycle entrypoints require this verified binding;
new withdrawal requests retain its immutable target UUID, and retry execution
checks both the caller and the freshly loaded pending row before any speaker RPC.
Only explicitly selected mock fixtures can run without a binding.

Existing speaker history needs a one-time, original-target adoption. See the
[upgrade procedure](../how-to/upgrading.md#speaker-ownership-upgrade) before
restarting an existing deployment. Reload does not change the running POP, speaker
configuration or controller mode. Credential rotation preserves identity; target
changes need an explicit drained transfer. These bindings assume one controller
per POP and exclusive physical-target use, not process leases or DNS-alias fencing.
HTTP(S) addresses may have only a root path: gRPC discards endpoint path prefixes,
so they cannot distinguish targets and are rejected before registration.

External repository implementations can read the normalized identity through
`SpeakerTarget::{backend, endpoint, namespace}` and issue a binding with the
public `VerifiedSpeakerBinding::new` constructor; its fields remain private.
Repositories are trusted issuers. They must serialize ownership registration,
persist or validate the exclusive POP/target assignment, finish any legacy
adoption atomically, and commit before constructing the binding. The constructor
performs no database checks. The result is startup consistency evidence, not an
authorization token or an interprocess lease. Keep endpoint coordinates out of
API responses and diagnostics.

`RepositoryTrait::register_speaker_target` defaults to an explicit unsupported
error so existing repository implementations remain source-compatible. They must
implement this contract before real-speaker startup can succeed; the default
never issues a binding or silently disables ownership checks.

## Traffic-rate actions

Both writers accept one action: discard without a rate, or police with a positive
integer bit rate that round-trips exactly through the `f32` bytes/second wire
representation. Fractional bytes are preserved, so 1–7 bits/second remain police
actions. Invalid actions are rejected before manual or detector intent is saved
or extended; startup, reload and playbook edits apply the same rate policy.

Withdrawals use the exact local match and do not depend on its saved action.
This allows cleanup of historical zero, missing or imprecise policing rates.
It does not change the exclusive speaker ownership requirement.

## GoBGP read-back

GoBGP inventory reads both IPv4 and IPv6 FlowSpec GLOBAL tables, including
nonselected local paths. In GoBGP v4.10.0, an empty `neighbor_ip` identifies
GoBGP-local provenance; received paths are excluded before decoding. UUIDs are
not populated by ListPath and do not identify ownership. Local paths from other
controllers are not distinguished from prefixd's paths; unknown rules are never
deleted by reconciliation. These provenance fields follow the pinned
[GoBGP v4.10.0 serializer](https://github.com/osrg/gobgp/blob/da824d99912e02124b53741245ee4186c381adcc/pkg/server/grpc_server.go#L214).

This is the accepted local RIB, not retained pre-policy injection intent. Global
import policy can reject an injected route, so successful AddPath alone does not
prove it appears in this inventory; see the pinned
[AddPath policy processing](https://github.com/osrg/gobgp/blob/da824d99912e02124b53741245ee4186c381adcc/pkg/server/server.go#L1323).

Both family streams must finish successfully, including trailers. Any family
failure or malformed/unsupported local row fails the entire observation; no
partial inventory is returned. The complete dual-family read and each peer read
have a 30-second deadline, including response bodies. Destination prefixes,
optional protocol equality, destination-port equality lists, and one traffic-rate
action are supported. Byte rates convert to bits/sec before exact integer/range
validation; zero means discard. Missing or ambiguous actions and extra match or
action semantics are errors. Unsupported unrelated local rules can therefore
block reconciliation observation and require operator attention.

## rustbgpd configuration

Normal `cargo build` includes rustbgpd. Local Compose uses owner-authenticated UDS:

```yaml
bgp:
  backend: rustbgpd
  rustbgpd:
    endpoint: "unix:///run/rustbgpd/grpc.sock"
  local_asn: 65010
  router_id: "10.10.0.10"
```

Both processes must run as the same UID. The immediate directory must be 0700 or
stricter and the socket 0600 or stricter, owned by that UID, without symlink
traversal. The client checks filesystem ownership and the server's Unix peer
identity on connection and reconnect. This path authenticates rustbgpd's
implicit local operator. Do not share the private volume with unrelated
containers. Every ancestor must be owned by root or the controller UID and
prevent untrusted directory replacement; writable ancestors require the sticky
bit. Root and the controller UID are trusted to maintain these paths. A listener
declaring `token_file` also requires `bearer_token_env` in prefixd.

### Remote mTLS

For a remote speaker, verify its certificate against a trusted CA and hostname,
and present the operator client identity:

```yaml
bgp:
  backend: rustbgpd
  rustbgpd:
    endpoint: "https://speaker.example:50051"
    ca_cert_path: "/etc/prefixd/credentials/server-ca.pem"
    client_cert_path: "/etc/prefixd/credentials/client.pem"
    client_key_path: "/etc/prefixd/credentials/client.key"
  local_asn: 65010
  router_id: "10.10.0.10"
```

Mount credentials read-only and readable by controller UID 999. The server
certificate needs the endpoint hostname in its SAN. Configure rustbgpd with all
three server TLS fields (`tls_cert_file`, `tls_key_file`, `tls_client_ca_file`).
Map the verified client certificate principal to `operator` under
`[security.grpc.roles]`, rather than configuring a TCP listener principal.
rustbgpd uses the full first `rustbgpd:` URI SAN, otherwise an email SAN or
Subject CN; prefixd sends no principal header. For example, a client with URI
SAN `rustbgpd:prefixd` needs:

```toml
[global.telemetry.grpc_tcp]
address = "0.0.0.0:50051"
tls_cert_file = "/etc/rustbgpd/credentials/server.pem"
tls_key_file = "/etc/rustbgpd/credentials/server.key"
tls_client_ca_file = "/etc/rustbgpd/credentials/client-ca.pem"

[security.grpc.roles]
"rustbgpd:prefixd" = "operator"
```

prefixd connects with TLS 1.3 only, using the same key exchange groups and
cipher suites as prefixd's HTTPS listener. The client negotiates
X25519MLKEM768 with rustbgpd v0.88.0. A classical-only TLS-terminating proxy
must support P-384. The v0.88.0 listener still accepts P-384
from clients without ML-KEM. A rustbgpd listener, or a proxy in front of it,
that offers only TLS 1.2, or only X25519 and P-256 key exchange, fails the
handshake. See [outbound connections](configuration.md#outbound-connections).

`ca_cert_path` is the whole trust store for this channel: when it is set, only
its CAs can vouch for the speaker, and the system CA store is not loaded, so a
public CA cannot vouch for a speaker you certify privately. Without
`ca_cert_path`, prefixd verifies the speaker against the system CA store, which
must load at least one certificate. The CA file is read when the controller
starts; a reconnect reuses it, so a replaced file takes effect on restart. To
rotate the CA, put the old and new CA in the file, restart every controller,
move the speaker to its new certificate, then remove the old CA and restart
again.

No hostname or certificate verification bypass is supported. The client
certificate and key must be supplied together. A server requiring bearer
credentials additionally needs `bearer_token_env` in prefixd. TLS fields are
rejected on plaintext and Unix endpoints. Changing the socket path changes
persistent target ownership; socket recreation and credential rotation do not.

On HTTPS, prefixd sends HTTP/2 keepalive pings even when idle. Without leases
the interval is 10 seconds and the reply timeout is 5 seconds. With leased
FlowSpec or blackholes, the interval is one tenth of `blackhole.lease_seconds`
(up to 10 seconds) and the timeout is half the interval, at least 500 ms.
Some gRPC proxies close connections that ping too often (`too_many_pings`),
which interrupts calls again and again. A proxy built on grpc-go allows one
ping in five minutes by default and none while idle: lower its minimum
(`MinTime`) below the interval and set `PermitWithoutStream`.

At the shortest lease (5 seconds), a silent drop takes up to 500 ms until
the next ping plus 500 ms for its timeout, apart from scheduling delays.
The next call opens a new connection. That leaves about 650 ms of one
renewal period for a retry, TLS handshake and reply. A peer that regularly
takes longer than 500 ms to answer needs a longer lease. A call already in flight
can fail. A slow reconnect or a continuing outage can still let a lease
expire. The controller logs loss on redial and recovery after the TLS handshake.

Loopback TCP remains available for isolated local deployments with
`endpoint: http://127.0.0.1:50051` and
`bearer_token_env: PREFIXD_RUSTBGPD_TOKEN`. Set that environment variable to the
server's private token-file contents; its configured principal needs `operator`.
Plain HTTP accepts only literal loopback IPs, not hostnames or container DNS.
Tokens and credential paths remain absent from settings API responses.

The Compose GoBGP profile binds its unauthenticated management listener only to
loopback in a namespace shared with its controller. Neither profile publishes a
management port. The `gobgp-net` container holds that namespace, so a GoBGP
restart or crash does not disconnect the controller. Selecting a different profile on existing state requires the
[upgrade and rollback procedure](../how-to/upgrading.md).

Initial network connections and TLS handshakes have a ten-second budget;
complete RPC attempts are bounded separately.

`proto/rustbgpd.proto` is the unmodified `rustbgpd.proto` asset of the
rustbgpd `v0.88.0` release. prefixd uses nothing that
v0.89 to v0.90.4 add. `just proto` checks the file offline against the
release checksum.
This is a protocol baseline, not
proof that an arbitrary binary reporting that version has passed the deployment
or router tests. v0.88.0 is the minimum daemon. rustbgpd v0.87.0 adds optional
keyset paging to `ListNeighbors`; prefixd leaves `page_size` at 0, which
returns one reply. A RIB timeout can omit retention-only neighbors and sent
counts. prefixd matches sessions by name and address, never by row order,
and rejects stale session state, not a missing count. Local blackhole read-back takes a
route's MED only from `med_attr`, the one MED field; any MED, including an
explicit 0, marks the row as not prefixd's. Upgrade rustbgpd to v0.88.0
before upgrading prefixd. At startup prefixd reads the version that `GetHealth`
reports and refuses a daemon older than v0.88.0, or one that reports no
readable version, with "upgrade the speaker first". See the [rustbgpd minimum
version](../how-to/upgrading.md#rustbgpd-minimum-version) and the
[v0.29.1 to v0.30.0 upgrade
procedure](../how-to/upgrading.md#v0291--0300).
Peer identity fields are decoded. Both export RPCs set `include_configured`,
so complete walks also identify managed peers without an Established session.
Reconciliation uses both batch export RPCs. A daemon rolled back while
prefixd runs is still caught at runtime: an `UNIMPLEMENTED` lease RPC withdraws the lease
capability and the leased add creates nothing.

prefixd does not call `MarkReplayComplete`. Leave prefixd out of
`global.gr_eor_replay_owners`; listing it would hold End-of-RIB until the
configured grace deadline. Reconciliation still restores desired state on its
normal poll. The daemon's optional timer-only grace window needs a separately
qualified replay budget and does not prove downstream retention or enforcement.

After a speaker restart, Graceful Restart selection deferral holds received
candidates and End-of-RIB until Graceful Restart peers send End-of-RIB or the
restart window (`gr_restart_time`, 120 seconds by default) expires. Since
v0.81.0, local FlowSpec and RTBH injections compete during that hold: IPv4
`/32`, IPv6 `/128` or routes carrying BLACKHOLE `65535:666`. This covers
prefixd's host blackholes and FlowSpec rules. Export policy and admission still
apply; local acceptance does not prove router receipt. A configured peer that
never reconnects no longer holds selection. `MarkReplayComplete` releases only
the separate End-of-RIB replay grace window. The shipped config's commented
example neighbor sets `graceful_restart = false`; keep it off on peers that do
not support Graceful Restart, and enable it only on real peers that support it.
With Graceful Restart on, use v0.90.4: on v0.88.0, a FlowSpec rule
or host blackhole removed around that hold
[can stay at a router until it ends](../how-to/upgrading.md#move-rustbgpd-to-0903),
and on v0.90.3 a slow-reading client receiving its first table in pages
[could keep a withdrawn FlowSpec rule while other routes kept changing](../how-to/upgrading.md#move-rustbgpd-to-0904).
v0.90.1 fixes the v0.90.0 limits after a planned restart for clients with both
IPv4 and IPv6 and very large tables: first tables go out in pages, and a client
no longer keeps a withdrawn route when its first table stops early. With
Add-Path, the client record limit can still hold the RIB in one step after a
planned restart while one family waits; `rbgp health` fails after 30 seconds and
`bgp_rib_paced_fallback_total{job="initial_replay",cause="ineligible_shape"}`
rises. It ends by itself, so do not restart the daemon for it. On v0.80.x,
before the minimum rose, the hold also applied to injected routes.

The v0.81.0 guarded speaker boundary supports direct target-IP actions through
separate, revision-fenced RPCs. The ordinary reader and scrubber reader validate
the complete action bytes and admission state of rules in prefixd's
`prefixd.scrub.` owner namespace before separating their lifecycles.
Unsupported or inconsistent attributes fail observation; neither reader drops an
unknown selector or action. A guarded rule of any other owner is excluded from
the ordinary reader and appears in the guarded inventory only as an occupied key
whose match still counts for victim overlap; prefixd never deletes it. Guarded
window issuance and deletion require an active controller fence, independently
of ordinary lease renewal. Adds and renewals check the controller turn that
selected their rows and an add's row expiry before dispatch; a
shared renewal stays authorized while any renewed row is live.

A diversion's [return leg](../how-to/scrubber-diversion.md#add-a-symmetric-return-leg)
is a guarded rule with no destination component and exactly one standard
community, the profile's `export_community`. The scrubber reader accepts that
community only under a `prefixd.scrub.` owner, and the controller treats the
rule as its own only when owner, key, community and revision match a durable
row. Any other destination-less local rule, guarded by another owner or
unowned, is an occupied key that affects every victim of its family, or of both
families when it has no prefix component. The speaker contract is unchanged;
the released fixtures cover it on v0.88.0, v0.90.3 and v0.90.4.

[Manual scrubber diversion](../how-to/scrubber-diversion.md) is disabled by
default. It requires configured per-POP profiles, qualified forwarding and export
isolation, fresh authenticated readiness and explicit arm/re-arm. It supports
host destinations and same-family targets, with no copying or legacy fallback.

### Connection errors

When prefixd cannot reach rustbgpd at startup, it exits with
`rustbgpd connection to <host:port> failed: <cause>`. For a Unix endpoint the
target is `unix:<path>`. The target is the endpoint's host and port, never its
userinfo. The cause comes from the error's source chain, not from rustbgpd's
log. TCP and TLS causes are fixed phrases below, so no token, credential path,
certificate field or peer-supplied text reaches them. Unix socket
owner-check refusals name the safe path, failed check, actual mode or UID and
required value, as listed in [Unix socket owner checks](#unix-socket-owner-checks).
A TLS alert proves only what its description says, so an alert cause names the
refusal and the Meaning column lists likely reasons.

| Cause | Meaning |
| --- | --- |
| `TLS handshake failed: unknown CA: the server certificate does not chain to ca_cert_path (or to the system store when ca_cert_path is unset)` | The speaker's certificate does not chain to `ca_cert_path`, or to the system store when it is unset. |
| `TLS handshake failed: name mismatch: the server certificate is not valid for the endpoint host` | The certificate is not valid for the endpoint's host name or IP address. |
| `TLS handshake failed: the server certificate is expired or not yet valid` | Check the certificate dates and both clocks. |
| `TLS handshake failed: the server certificate is invalid` | prefixd rejected the certificate for another reason, such as a bad signature or wrong key usage. |
| `TLS handshake failed: no common protocol version: prefixd requires TLS 1.3` | The speaker, or a proxy in front of it, offers only TLS 1.2. |
| `TLS handshake failed: the server refused the handshake` | The speaker sent `handshake_failure`: it found no acceptable parameters. For example, it supports neither ML-KEM nor P-384, no TLS 1.3 cipher suite prefixd offers, or no signature scheme prefixd accepts, or its policy refused. |
| `TLS handshake failed: no common key exchange group or cipher suite` | prefixd itself found no key exchange group or cipher suite in common with the speaker. |
| `TLS handshake failed: the server requires a client certificate` | Set `client_cert_path` and `client_key_path`. |
| `TLS handshake failed: the server refused the client certificate` | The speaker rejected the client certificate, for example because it does not trust its issuer or the certificate expired. |
| `TLS handshake failed: the server denied access, for example because its policy rejects the client certificate` | The speaker sent `access_denied`: its access control refused the connection after checking the credentials. |
| `TLS handshake failed: the server sent a TLS alert` | The speaker sent another TLS alert. Check its log. |
| `TLS handshake failed: no common TLS parameters` | The speaker lacks another TLS feature prefixd requires. |
| `TLS handshake failed: the server did not speak TLS as expected; is the endpoint a TLS listener?` | The endpoint answered with something other than a valid TLS handshake, such as plaintext gRPC on an `https://` endpoint. |
| `TLS handshake failed: TLS error` | Another TLS failure. |
| `the server did not negotiate HTTP/2 (ALPN h2)` | The endpoint is not a gRPC listener: it did not select `h2`, or it advertises only other protocols such as `http/1.1`. |
| `connection refused: nothing listens there` | No listener on that address and port. |
| `DNS lookup of the endpoint host failed` | The host name does not resolve from the controller. |
| `host or network unreachable` | No route to the endpoint from the controller. |
| `connection timed out` | No connection and handshake within the ten-second budget. |
| `the server closed the connection` | The speaker or something in the path reset or closed the connection during setup. |
| `permission denied` | The operating system refused the connection, for example a local firewall or SELinux policy. |
| `no such socket` | The Unix socket does not exist. |
| `unclassified error` | The connection failed in a way prefixd does not classify. |

The controller exits nonzero as before. A durable RPC that fails while the
channel reconnects logs `retrying rustbgpd RPC` with the same phrase in its
`cause` field, and its final error ends with `RPC failed: Unavailable: <cause>`.

#### Unix socket owner checks

The controller's user must own the immediate directory and socket. The immediate
directory must be mode `0700` or stricter, the socket `0600` or stricter, and
neither may contain group or world permissions. Every higher ancestor must be a
real directory owned by root or the controller's UID, with group and world write
off or the sticky bit set. The socket must be a real Unix socket, the immediate
directory path must resolve to itself, and the connected peer's UID must match
the controller's UID.

| Check | Refusal cause | Fix |
| --- | --- | --- |
| Missing parent directory | `socket path {path} has no parent directory; prefixd requires mode 0700 or stricter and owner uid {expected_uid}` | Use a socket path with a private directory. |
| Immediate directory is a symlink | `socket directory {path} is a symbolic link, not a directory; prefixd requires 0700 or stricter and owner uid {expected_uid}` | Point `endpoint` at the real directory, not a symlink. |
| Immediate directory is not a directory | `socket directory {path} is not a directory; prefixd requires 0700 or stricter and owner uid {expected_uid}` | Replace it with a directory owned by the controller's UID, mode 0700. |
| Immediate directory wrong owner | `socket directory {path} is owned by uid {actual}; prefixd requires 0700 or stricter and owner uid {expected_uid}` | Run both processes as the same UID or `chown` the directory to `{expected_uid}`. |
| Immediate directory too permissive | `socket directory {path} has mode {actual:04o}; prefixd requires 0700 or stricter and owner uid {expected_uid}` | Set the directory to `chmod 0700`. |
| Ancestor is a symlink or not a directory | `socket ancestor {path} is a symbolic link, not a directory; prefixd requires a directory owned by uid 0 or {expected_uid}` / `socket ancestor {path} is not a directory; prefixd requires a directory owned by uid 0 or {expected_uid}` | Use a real directory path with no symlink traversal. |
| Ancestor wrong owner | `socket ancestor {path} is owned by uid {actual}; prefixd requires owner uid 0 or {expected_uid}` | Make the ancestor owned by root or the controller UID. |
| Ancestor too permissive | `socket ancestor {path} has mode {actual:04o}; prefixd requires group and world write to be off or the sticky bit set (for example 0755 or 1777)` | Remove group/world write or set the sticky bit. |
| Socket is not a Unix socket | `socket {path} is not a Unix socket; prefixd requires a socket with mode 0600 or stricter owned by uid {expected_uid}` | Point `endpoint` at the daemon's Unix socket. |
| Socket is a symlink | `socket {path} is a symbolic link, not a socket; prefixd requires a socket with mode 0600 or stricter owned by uid {expected_uid}` | Use the real socket path. |
| Socket wrong owner | `socket {path} is owned by uid {actual}; prefixd requires a socket with mode 0600 or stricter owned by uid {expected_uid}` | Run both processes as the same UID or `chown` the socket. |
| Socket too permissive | `socket {path} has mode {actual:04o}; prefixd requires 0600 or stricter and owner uid {expected_uid}` | Set the socket to `chmod 0600`. |
| Parent resolves elsewhere | `socket directory {path} resolves to {canonical}; prefixd requires a real directory path with mode 0700 or stricter and owner uid {expected_uid}` | Use the canonical directory path in `endpoint`. |
| Peer UID mismatch | `socket {path} is served by peer uid {actual}; prefixd requires uid {expected_uid}` | Run rustbgpd and prefixd as the same UID. |

### Scoped and interface-only neighbors

Peer observations keep an IPv6 link-local endpoint scoped as `fe80::1%eth0`.
The same address on another interface remains a distinct peer, including in
blackhole export rows. Numbered peers keep a canonical bare IP. Interface-only
neighbors use `interface:eth0` as their stable metric name, with the learned
scoped endpoint as the observed address, or `interface:eth0` until discovery.
An unbound neighbor cannot be reported as Established. Malformed, duplicate or
inconsistent identity fails the complete observation rather than dropping a row.

A link-local export row without interface scope, as a daemon rolled back
below v0.80.0 reports, fails observation because prefixd cannot identify it
safely. This does not change route injection or withdrawal. See the
[upgrade notes](../how-to/upgrading.md#rustbgpd-v080).

## Released controller qualification

The scoped controller promotion is released: v0.88.0 is the minimum controller
contract version, for global and VPN paths alike. Compose pins v0.90.4, which is
also the default local fixture version. CI runs the lifecycle, TTL and restart
suite against each released image in
[releases.json](../../tests/fixtures/rustbgpd/releases.json), the qualified
releases: v0.88.0, v0.90.3 and v0.90.4. It also checks that startup refuses the
released v0.87.0 image. Image OCI source revisions match the dereferenced
release-tag commits. This qualifies the local controller boundary on Linux
amd64, independently of router interoperability.

Run the same isolated suite locally with Docker available:

```bash
PREFIXD_RUSTBGPD_TEST_VERSION=0.88.0 scripts/test-rustbgpd.sh
PREFIXD_RUSTBGPD_TEST_VERSION=0.90.3 scripts/test-rustbgpd.sh
PREFIXD_RUSTBGPD_TEST_VERSION=0.90.4 scripts/test-rustbgpd.sh
# each run includes the v0.87.0 refusal
```

Fixtures bind ephemeral loopback ports, create an owner-only bearer token, and
remove their containers and token files afterward. They reuse the existing
client/channel and desired-state repository across a forced speaker-process
restart, prove local intent was lost, and verify exact dual-family actions are
restored by the running poller within its configured interval after readiness.
The next converged poll performs no repairs. Unknown local keys are preserved.

On a speaker restart, prefixd's active database rows remain desired state. The
next successful inventory poll repairs missing rules sequentially. With opt-in
leasing, a changed `CheckLiveness` incarnation also wakes reconciliation before
the next renewal or inventory poll, as described below. There is no concurrent
replay fan-out. Recovery time includes speaker readiness, fencing, database
access and RPC completion; neither polling nor probe cadence is a wall-clock
recovery SLA under failures or a large backlog.

Monitor `prefixd_reconciliation_repairs_total{status="success"}` for repaired
local intent and `{status="error"}` for rejected repairs. Repair errors also make
`prefixd_reconciliation_runs_total{status="error"}` increase; other missing
rules are still attempted. For example, alert on
`increase(prefixd_reconciliation_repairs_total{status="error"}[5m]) > 0`, and
investigate unexpected repair spikes after restarts.

A [full leased re-add](#injection-lease) also sends rules the speaker still
holds. Each rule is classified by the inventory read in the same pass. One held
with the same action and attributes counts in
`prefixd_lease_readds_total{status}` and logs `reason` `lease re-add`; a missing
or different one is a repair. A controller restart within the lease therefore
raises only `prefixd_lease_readds_total`, while a speaker restart raises the
repair counter. Alert on `prefixd_lease_readds_total{status="error"}` as well;
a failed re-add stays pending and is retried on the next pass. These metrics
report local RPC outcomes, not downstream enforcement or a confirmed restart
count.

## Rule and reconciliation semantics

Automatic detector intent uses IPv4 `/32` and IPv6 `/128` host destinations.
ICMP floods use protocol 1 for IPv4 and 58 for IPv6 before reaching either
speaker adapter. The manual mitigation API accepts `icmp` for IPv4 protocol 1
and `icmpv6` for IPv6 protocol 58; cross-family choices, and either one with
destination ports, return `400` before persistence or speaker mutation. FlowSpec
ports match only TCP and UDP.

The rustbgpd adapter supports destination prefix, optional protocol, equality
lists of destination ports, and discard or traffic policing. Components are sent in RFC
type order. Policing uses bits/sec in prefixd and floating-point bytes/sec in
the daemon; rates that cannot be represented exactly are rejected. Unsupported matches or
actions must produce an error instead of being dropped during decoding.

Add is an upsert; reapplying unchanged intent succeeds. Delete requests opt into
`allow_missing`, so an already absent rule is success. Unknown mutation outcomes
and missing read-view acknowledgements are errors, including an empty response
from an older daemon that ignored the selector.

Both address families are read from retained local intent with
`received_peer_address = "0.0.0.0"`. A nonselected local rule still exists and
must not trigger repeated injection. No received peer's rule is withdrawn by
this API. Other controllers sharing local injection are not distinguished by an
ownership marker; unknown local rules are currently reported, not deleted.

The reader and the guarded inventory read each family in pages of 1000 rules
(`page_size`), following `next_page_token` to the last page. Every reply must
acknowledge the received view and keep the same `page_version` and `total_count`; a
missing version fails the whole read, including on a single-page or empty
view. Every reply's cumulative row count must not exceed `total_count`, and the
final row count must equal it; a mismatch fails the whole read, and no reply is
treated as an unpaged whole view. A stale or long-lived stale local row,
a repeated token or a page error also fails
the whole read; no partial set is returned or reconciled. `ABORTED` between
pages discards the rows and restarts the family's read from the first page, at
most three attempts with a jittered backoff of 50-200 ms. A family with more
than 1000 rules needs a continuation. Since rustbgpd 0.86.0, paged
`ListFlowSpecRoutes` reads use a version shared by the received and selected
FlowSpec views, separate from unicast. Each of these can invalidate a continuation:
any local FlowSpec add or delete, including prefixd's own during
an attack; a FlowSpec selection change from any peer; a peer coming up, being
deleted or being rebound; and injection lease expiry. With rustbgpd's
`[flowspec] validation = "rfc9117"`, unicast churn can also abort a read even
when no FlowSpec rule changed, if validation rechecks a covered destination.
The error reports a changed speaker view, not which change caused it.
A failed inventory never supplies rows for repair or cleanup.
One deadline covers every page, attempt
and backoff of a family's read: 90 s for the reader and 3 s for the guarded
inventory. A row's `pending` flag is live status that `page_version` does not
fence; neither reader uses it.

FlowSpec reads have no opt-in for a rustbgpd startup selection release:
`ListFlowSpecRoutes` has no `accept_releasing`, so rustbgpd holds them while a
deferred unicast selection publishes after a restart. On a full table, the
reader and the guarded inventory (3 s per family) can wait out their
deadlines and fail closed. This predates paging. A fix
needs a FlowSpec opt-in in rustbgpd; until then prefixd fails closed and reads
again on the next pass.

New detector and manual mitigations are persisted as Active desired intent before
announcement. Speaker errors retain that row for readable recovery and return a
request-local unconfirmed outcome; they do not prove rejection or delete intent.
Active status and creation notifications describe desired state, while successful
announcement metrics describe local RPC acceptance. This is not the full durable
desired/acknowledged revision ledger or write-only recovery contract.

Both backends check every FlowSpec and blackhole attempt right before they send
it, after any client wait or retry delay:

- The controller must still hold the fence it held when it read the state behind
  the change. Losing the fence and taking it back does not count.
- An add must be before its mitigation's expiry. An attempt gets the shorter of
  its own deadline and the remaining lifetime. A delete has no expiry check.

A call that loses either while it waits is canceled and is not retried. Before
anything was sent, a lost fence is reported as standby, and an expiry or a
timeout as not sent. A call that may have been sent is reported as unconfirmed.
If an earlier attempt had an unknown outcome, its error is the one reported.

Canceling is not proof that the speaker did nothing: a request the connection
has already taken can still be applied after a takeover or an expiry. Neither
speaker checks prefixd's fence, so the next pass reads the speaker and corrects
it. Lease renewal does not need the fence. See
[ADR 042](../adr/042-controller-fence.md).

Reconciliation reads the complete desired owner inventory for its POP. Malformed
persisted rows fail the pass before repairs begin. Pending creation rows are
excluded from repairs and status-active counts; expired and pending-withdrawal
rows remain counted until their terminal transition but cannot be re-announced.
Expiry enumeration also filters POP before decoding and fails on malformed
eligible owned rows. Existing durable withdrawals are still attempted when expiry
enumeration fails; every withdrawal retains its independent ownership validation.

The scheduler compares NLRI identity and exact supported traffic-rate actions.
A missing rule or a differing discard/policing action is repaired with an upsert;
the next converged poll sends no announcement. Pending and expired siblings still
count when checking unique ownership. Ambiguous owners or invalid desired actions
block their own ownership key while independent repairs continue. Multiple local
rows for one NLRI or unsupported observed actions fail the complete observation
stage before any repair; withdrawal cleanup remains independent. Ownership checks
treat repeated identical port terms as equivalent, while observation preserves
their distinct NLRI identity. The writer also confirms that an observed match
addresses the saved backend route before accepting convergence or repairing it.
GoBGP preserves port-term order: a reordered alias is rejected without a write.
rustbgpd uses the same sorted-port encoding for comparison, injection and deletion.
Repairs retain the saved match so its immutable withdrawal intent remains valid.

Action repair assumes one running controller per POP and exclusive administration
of its physical speaker target. The persistent binding is consistency evidence,
not a process fence; the advisory-lock controller fence keeps a second
controller that shares the database in standby. Neither reader distinguishes an external controller's local
rule with the same match from action drift; such shared-writer protection is not
provided. Unknown matches and other POPs' desired rows do not authorize writes.
GoBGP import policy must preserve supported actions for convergence. Successful
injection does not prove retained post-policy state, export-policy acceptance,
router receipt, or traffic enforcement.

Mandatory TTLs for unleased rules are enforced by the running controller. Losing
prefixd does not drop a separate daemon's router sessions or automatically expire
those rules. rustbgpd [injection leases](#injection-lease), on for FlowSpec in
the shipped rustbgpd config, let the speaker remove leased intent after renewal
stops; enabling them does not convert existing unleased rules. Monitor
controller availability and restore reconciliation after failure.

## Controller stop and failure behavior

What prefixd leaves at the speaker when it stops depends on the rule kind, the
speaker and the lease setting, not only on the desired rows in PostgreSQL. This
table is the single comparison. It describes speaker and controller state, not
router enforcement: a removed local route does not prove that a router dropped
the mitigation, and a retained one does not prove that traffic is filtered.
Lease expiry removes local speaker intent only; a received rule with the same
key and routers acting as Graceful Restart helpers can keep it for their own
timers.

| Rule kind | Speaker and setting | Controller stop | Controller crash loop | PostgreSQL outage | Speaker restart |
| --- | --- | --- | --- | --- | --- |
| FlowSpec | rustbgpd, shipped config (`bgp.rustbgpd.leased_flowspec: true`) | Leased. rustbgpd withdraws the rules within one lease after the last renewal, plus its RIB queue lag. When prefixd returns, reconciliation expires overdue mitigations and re-adds still-desired rules. | A start that passes the startup checks adopts the owner's live lease and seeds the TTL bound from the POP's stored active leased rows. It renews at once, before reconciliation and without the fence, only when those rows have a future latest expiry; an empty or overdue stored set stops renewal until a read or leased write confirms active intent. A restart loop therefore cannot keep leased rules past the latest stored leased `expires_at` plus the margin and one lease. An active start that reaches reconciliation also re-adds active leased rules. A start refused before renewal does not extend the lease, and a gap longer than one lease lets rustbgpd withdraw the rules. | Renewal is unfenced and continues until the TTL bound: one margin after the latest leased `expires_at` from the last successful read or leased write, including an expiry already past. Renewal then stops, and rustbgpd withdraws the rules within one more lease, plus its RIB queue lag. | rustbgpd loses its local routes and lease generations. A running controller detects the changed incarnation or a refused renewal and wakes a full leased re-add at once; a stopped controller re-adds at its next startup. |
| FlowSpec | rustbgpd, `leased_flowspec: false` or the key omitted (code default) | Unleased. Rules stay announced until prefixd returns or an operator withdraws them; TTL expiry waits for the controller. When prefixd returns, reconciliation expires overdue mitigations. | Unleased; rules stay announced. A start that reaches reconciliation expires overdue rows, but nothing withdraws active rules while the controller is down. | Rules stay announced. Expiry, repair and new mutations wait for the database and a fence turn. | rustbgpd loses its local routes. A running controller repairs missing rules on its next reconciliation pass; a stopped controller leaves them absent until it returns. |
| FlowSpec | GoBGP profile (no lease) | Unleased. Rules stay announced until prefixd returns or an operator withdraws them; TTL expiry waits for the controller. When prefixd returns, reconciliation expires overdue mitigations. | Unleased; rules stay announced. A start that reaches reconciliation expires overdue rows, but nothing withdraws active rules while the controller is down. | Rules stay announced. Expiry, repair and new mutations wait for the database and a fence turn. | GoBGP loses its local rules. A running controller re-announces them from persisted intent on its next reconciliation pass; a stopped controller leaves them absent until it returns. |
| Blackhole | rustbgpd, `blackhole.enabled: true` and `blackhole.leased: true` | Leased. rustbgpd withdraws the routes within one lease after the last renewal, plus its RIB queue lag. When prefixd returns, reconciliation expires overdue mitigations and re-adds still-desired routes. | As leased FlowSpec: a start that passes the startup checks seeds the shared lease's TTL bound from the stored active leased rows and renews it at once, before reconciliation and without the fence, only when those rows have a future latest expiry; an empty or overdue stored set stops renewal. A restart loop therefore cannot keep leased routes past the latest stored leased `expires_at` plus the margin and one lease, and an active start that reaches reconciliation also re-adds the routes. A start refused before renewal does not extend the lease, and a gap longer than one lease removes the routes. | Uses the same owner lease and TTL bound as leased FlowSpec, and the bound counts both kinds together; renewal stops at the bound and rustbgpd withdraws the routes within one more lease, plus its RIB queue lag. | rustbgpd loses its local routes and lease generations. A running controller detects the changed incarnation or a refused renewal and wakes a full leased re-add for both kinds at once; a stopped controller re-adds at its next startup. |
| Blackhole | rustbgpd, `blackhole.enabled: true` and `blackhole.leased: false` (default) | Unleased. Routes stay announced until prefixd returns or an operator withdraws them; TTL expiry waits for the controller. When prefixd returns, reconciliation expires overdue mitigations. | Unleased; routes stay announced. A start that reaches reconciliation expires overdue rows, but nothing withdraws active routes while the controller is down. | Routes stay announced. Expiry, repair and new mutations wait for the database and a fence turn. | rustbgpd loses its local routes. A running controller repairs them on its next reconciliation pass; a stopped controller leaves them absent until it returns. |

**The default is split.** `blackhole.leased` defaults to `false`, and the
shipped `configs/prefixd.yaml` does not set it. Enabling blackholes on that
install therefore puts unleased RTBH routes beside
[leased FlowSpec](configuration.md#leased-flowspec), with the different stop
behavior in the table. Set `blackhole.leased: true` when enabling blackholes
against rustbgpd so both rule kinds share one owner and lease and lapse
together. Existing unleased routes are not converted; they stay unleased until
withdrawn or expired. The change is hard to undo: while leased blackholes are
active or awaiting withdrawal, startup refuses `blackhole.enabled: false` or
`blackhole.leased: false`, and it refuses quotas whose leased FlowSpec and
blackhole keys together exceed rustbgpd's per-owner key cap; see
[leased blackholes](configuration.md#leased-blackholes). GoBGP provides neither blackholes nor a lease, and
startup refuses `blackhole.enabled` without the speaker capability.

**Alert on restart loops.** A start that fails before serving `/metrics`
leaves the scrape down, so `PrefixdDown` and, while leased mitigations are
active, `PrefixdLeasedMitigationsAtRisk` fire; see the
[availability alerts](../how-to/grafana.md#availability-alerts). prefixd exports
no restart counter, so a loop that serves metrics between crashes can keep
`up` flapping without firing either. A restart loop that passes the startup
checks seeds its renewal bound from stored leased state, so it cannot keep
leased rules or routes past their TTL bound; repeated restarts still flap
metrics and interrupt reconciliation. Alert on the supervisor's restart count
as well, such as systemd's `NRestarts` or Docker's `RestartCount`.

**One lease covers both kinds.** Leased FlowSpec uses `blackhole.lease_seconds`
even when `blackhole.enabled` is false. The value defaults to 60 and accepts
5 through 3600. Any leased add moves the owner's whole deadline, and every
leased rule and route of that owner counts toward one TTL bound. The margin is
`max(blackhole.lease_seconds, timers.reconciliation_interval_seconds +
blackhole.lease_seconds / 3)`. At startup, before the first renewal, an
enforced controller seeds the bound from the POP's stored active leased rows: a
future latest expiry uses the margin, an already-past latest expiry stops
renewal at once, and an empty leased set stops renewal until a read or leased
write confirms active intent. Dry-run controllers do not seed or renew. A
failed startup read fails startup with the storage error before any renewal,
like the other startup checks. Reads after startup keep the margin
above, including for already-past expiries, and a read or leased write with
active intent resumes renewal at once. A standby seeds the same way and reads
leased intent on the reconciliation interval. Each controller uses its own
last observation. If the database fails before a standby sees a shorter
unban hold, the original deadline can still govern renewal. The same applies
if an uncertain commit lands after a later inventory read. Allow the margin
and one more lease after that original deadline, plus RIB queue lag
([ADR 036, section 5](../adr/036-unban-hold.md#5-bounds)).
Health reports `speaker.lease.renew_until` and
`renewal_stopped: "ttl_bound"`; the full rule is in
[ADR 003](../adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls).

Before changing a lease setting, an operation mode or a release, read the
upgrade guide's [leased mitigation outage alert](../how-to/upgrading.md#leased-mitigation-outage-alert),
[lease re-adds and repairs](../how-to/upgrading.md#lease-re-adds-and-repairs),
[mitigation origin mode](../how-to/upgrading.md#mitigation-origin-mode) (a
dry-run controller never renews, and downgrading below that release drops its
origin-mode protection), [v0.26.0 → 0.27.0](../how-to/upgrading.md#v0260--0270)
which shipped the FlowSpec lease, and
[downgrading to 0.26.0](../how-to/upgrading.md#downgrading-to-0260). For a
restart or a downgrade with leased rules active, see
[controller restart](../how-to/upgrading.md#controller-restart),
[database schema version and downgrade](../how-to/upgrading.md#database-schema-version-and-downgrade),
and [rollback 0.30.0 to 0.29.1](../how-to/upgrading.md#rollback-0300-to-0291).

## Withdrawal recovery

Detector unban, operator single/bulk withdrawal and TTL expiry persist immutable
deletion intent before RPC. Once saved, an uncertain speaker reply, fence loss
or failed completion keeps that intent pending, suppresses repair of its rule
and retries cleanup on the same target; an operator withdrawal answers `202`
with the last known status and original metadata. State, original-actor audit
and operation completion commit atomically after confirmed deletion. Conflicting
owners and foreign POPs cannot authorize deletion; stale local requests are
rejected before sending a new RPC.

Canonical ownership includes legacy prefix spellings. New manual duplicates
return 409 before speaker mutation; detector events reuse one existing owner.
Ambiguous multiple owners are rejected. An expired legacy sibling cannot delete
a live owner's rule; after the last owner expires, cleanup retires all rows.
Pending enforced-mode cleanup remains pending in dry-run and resumes when
enforcement returns; dry-run never supplies a deletion acknowledgement.

Independent housekeeping and peer observations continue after failed mutations.
Each scheduler mutation rechecks the current row and pending intent under the
shared lifecycle mutex and releases it before the next rule. On both backends,
one background add or delete gets 30 seconds in total. Up to three attempts
share that time, including the wait for a client, the 100 and 200 ms backoffs,
and the response body and trailers. A quick transient failure can recover in
the same turn. A silent speaker uses the whole budget on the first attempt.
Reconciliation retries unfinished work from durable intent on a later pass.

While active, a one-second expiry tick withdraws this POP's due rules without a
full pass. During a long FlowSpec or blackhole repair pass, the same check also
runs between repair candidates. Open-attack renewal runs in a separate task
that waits one second after each check. It does not wait for a speaker
inventory walk, but it shares the lifecycle mutex with individual mutations.
Orphan cleanup does not run the check, so its deletes can delay expiry by their
own mutation budget. Standby does no expiry work and these checks do not change
withdrawal retry or attribution. A failed read or delete stops further checks
for that pass and pauses expiry ticks until the next normal pass, while a
failed save skips only that row.

### Scheduler database waits

Expiry, pending withdrawals, repairs and orphan checks each get five seconds
of database work per candidate under the lifecycle mutex. This is not a
five-second limit on a pass, a speaker call or a commit. One second is kept
for completion or a speaker audit. With the server cleanup margin, about
3.5 seconds are available for database work before a delete.

A failed read does not authorize a repair or cleanup. Other candidates get
independent turns. A saved withdrawal resumes with the delete checks on the
next pass. If even those checks take too long every time, the route can remain
installed and every pass can fail. Check
`prefixd_reconciliation_runs_total{status="error"}` and the `operation`,
`phase`, `elapsed_ms` and `cause` in `database work timed out before commit`.
`client_deadline` means the client ran out of time, including the allowance
for returning the connection. `pool_timeout` means the pool's own checkout
timer expired. PostgreSQL lock waits and statement cancellations report
`55P03` and `57014` respectively. A failed safelist read while checking a
present blackhole is a run error and does not increment
`prefixd_reconciliation_repairs_total`: only a speaker mutation attempt counts
as a repair. A missing commit reply is logged as `database
commit outcome unknown` with the `operation` and the mitigation, event or signal
group ID; check the stored state and audit. During expiry work (a pass, the
on-time tick or a between-repair check), the warning `withdrawal completion not
confirmed` can follow it with the mitigation and operation IDs. An orphan
delete can succeed without an audit if recording it fails; check the local RIB
before intervening. An audit failure does not undo an accepted add.

A detector ban gets the same five seconds once for all of its rules, with the
last second kept for a blackhole's add audit and the event outcome. See
[Ingest attack event](api.md#ingest-attack-event) for what the detector
receives when that time runs out.

### Interactive speaker deadline

A caller holding the lifecycle mutex cannot wait for that budget, so admission,
manual creation, operator single and bulk withdrawal, detector unban and
safelist withdrawal make at most one attempt per mutation, with a fixed
three-second deadline. After the delete of a blackhole at
[transit providers](api.md#blackhole-at-transit-providers), the read of the peer
sessions gets only what is left of these three seconds.

For a detector ban, all FlowSpec adds for one event share a six-second window
from the first dispatch. Each call gets at most three seconds or the time left,
whichever is shorter. After the first timeout or the end of the window, prefixd
continues admitting rules in order but sends no more adds for that event.
Look for `no add sent: event speaker window closed` with each skipped
`mitigation_id`. Unlike a timed-out add, that rule never reached the speaker
during this event. Reconciliation installs it if it is still needed.
A definite failure such as a refused connection does not close the window.
Each event in a batch or signal adapter gets its own window.

This limits speaker waits, not the whole request or lifecycle lock. Work between
adds consumes elapsed time, but the cutoff never cancels a database read or
commit. It does not apply to manual creation, unban, blackholes or the scheduler.

- A timed-out add keeps the persisted row and returns `202` with
  `"announcement_outcome": "unconfirmed"`. Reconciliation repairs it from the
  durable intent. It is never reported or counted as a successful install.
- A timed-out delete stays pending with its recorded actor, reason and operation
  ID. An operator withdrawal answers `202` pending with its last known status;
  detector unban and safelist withdrawal keep their existing error contracts.
  The pending request blocks re-announcement, and reconciliation completes that
  original operation.
- The unleased blackhole admission pre-read has its own three-second limit. A read
  that errors or does not answer in time refuses the admission and adds nothing;
  it is never treated as an empty inventory.
- A safelist addition records intent for every covered withdrawal before any
  delete, then finishes each request in its own lifecycle turn. It stops after
  the first failed delete; saved requests remain pending for reconciliation. A
  detector unban stops at its first failed withdrawal.

A speaker that needs more than three seconds for one mutation now gets these
outcomes on every interactive call, and its rules are installed or removed by
reconciliation instead.

An interactive request queued behind TTL expiry, reconciliation repair, a
safety recheck or a lease re-add can still wait up to 30 seconds for that
speaker mutation. This limit applies to the speaker call, not database work,
other requests ahead in the queue or the whole scheduler pass.

A small window remains when an operator withdraws a rule within seconds of its
timed-out add. If the delete reaches the speaker first and answers not found,
the withdrawal completes; an add that the speaker applies afterward leaves a
local route with no live owner. What happens next depends on the route kind:

- A FlowSpec rule stays in the unknown count. Reconciliation does not delete
  it. Renewing the shared rustbgpd lease can keep it alive. For this target's
  leased rules, a `possible late add` warning names the mitigation and operation
  if the frozen match, scope, action, targets and owner agree with a completed
  withdrawal or expiry of this POP and no live or pending owner holds the key.
  GoBGP and unleased rules lack owner evidence. See
  [manual checks and removal](../how-to/troubleshooting.md#possible-late-flowspec-add).
- A blackhole route, unleased or leased under this controller's owner, is
  withdrawn by the next reconciliation pass and audited as orphaned when it
  exactly matches the frozen route of a withdrawn or expired, enforced-origin
  blackhole row of this POP, and no live row or pending withdrawal holds its
  prefix. The match is searched among the newest 100 rows for that victim. Any
  other blackhole route is reported as unknown and left in place.

A timed-out rustbgpd delete can also arrive after its retry succeeds and a
new FlowSpec rule or blackhole reuses the same key and injection owner.
Ordinary deletes carry no admission revision, so the delayed request can remove
the replacement, even after a repair. The active rule stays in the database
and the next successful repair puts it back.

After repair, prefixd checks up to 100 candidate hashes in one history read
and defers the rest to later passes. It compares the newest eight completed
speaker withdrawals per hash and warns about incomplete history only for
unmatched rules. Before reporting a match it rereads pending withdrawals,
then active rows, within the same 800 ms budget. A new owner or pending
withdrawal blocks the warning. If either read fails, prefixd retries on the
next pass. An admission can still race the final read. A timeout, purged
history or an older match can leave a rule unattributed. Prefixd logs
`unknown route in BGP RIB` for every unknown rule on every complete pass.
It retries unmatched candidates after ten minutes, since an admission and
withdrawal can both finish between passes. It logs a possible match once
until the rule changes, stops being a candidate or the controller changes
epoch. A restart loses that memory. Check current ownership before acting.

Health still reports the daemon's own state, so an unconfirmed add is never
presented as a successful install.

Active mitigation gauges count local database status, including expired or
pending rows awaiting confirmed cleanup; they are not proof of enforcement.
rustbgpd session observations use peer addresses as unique names, so neighbors
sharing a description retain separate metric series.

This is a fixed-target, single-controller contract. Drain pending requests before
changing targets or downgrading; see [the upgrade guide](../how-to/upgrading.md#pending-withdrawals-and-rollback).
Application status and local speaker intent do not prove router enforcement.

## Blackhole lifecycle and reconciliation

Blackhole host routes ([ADR 027](../adr/027-blackhole-mitigations.md)) are
owned through prefixd's database ledger, meaning an enforced row or pending
withdrawal for this POP and target. With `blackhole.leased`, a route is also
held under the controller's injection owner, which the speaker checks on
every add and delete. Admission freezes the configured next hop, communities
and owner (empty for an unleased route) into the row; repair and withdrawal
use that frozen route, so a configuration change affects only new
blackholes.

The add outcome compares the add with the speaker's previous local route at
the key. It is local RPC acceptance, not export or enforcement. A re-add of a
route the speaker still holds, such as the leased re-add after a controller
restart or each retry of a partial re-add, is `unchanged`: it is logged but
writes no audit entry, so retries cannot flood the audit log. After a speaker
restart the same re-add is `created` and audited. A `replaced` outcome on an unleased
admission means a local route appeared at the prefix after the pre-read; it is
logged as an error and the audit entry records it. An unleased reconciliation
repair that returns `replaced` overwrote a different local route at the prefix
and is logged and audited the same way. Both increment
`prefixd_blackhole_replaced_total{pop}` and trigger the shipped
[replacement-conflict alert](../how-to/grafana.md#replacement-conflict-alert).
The alert records a historical local replacement, not ongoing conflict or
router enforcement; leased adds do not increment this counter.

Enforced admission returns `409` without persisting or adding when the prefix
already has a live owner or has a pending withdrawal. Unleased admission also
returns `409` when the prefix holds a local route that the ledger does not
own. A pre-read of the speaker detects that untracked route, whether
prefixd-shaped or unrecognized, including another `path_id` at the prefix; a
failed pre-read persists nothing. Leased admission skips the pre-read: the
speaker refuses a leased add on a key held by another owner or by none
atomically, and prefixd then returns `409` and withdraws the new row locally,
audited as `untracked local route at admission` with a bounded reason suffix,
without a delete. `owner_mismatch` means another injection owner holds the key;
`key_unowned` means it has no owner. These reasons come from rustbgpd's typed
`google.rpc.ErrorInfo` in the `rustbgpd` domain, never its message text. Missing,
malformed, conflicting or unknown details use `unspecified` and preserve the
same no-touch `409`. The suffix appears in the `409` body and audit reason;
reconciliation errors and operational logs retain the bounded reason as well.
Otherwise the row is persisted first, then added. Immediately before every add, at
admission and on each repair, prefixd rechecks the safelist under the
lifecycle mutex. A failed lookup sends nothing. A victim safelisted since
admission gets a system withdrawal with the reason `safelisted after
admission` instead of an add.

A refused `RenewLease` still reports `last_renewal_result: not_live` in lease
health and requests a full leased re-add. Its operational log distinguishes a
typed `generation_not_live` refusal from `unspecified` details.

Withdrawal intent records `rule_kind` `blackhole` and the frozen route with
its owner. Detector unban, operator withdrawal, TTL expiry and the safelist
withdrawal delete through `DeletePath` with that owner and `allow_missing`,
where `NOT_PRESENT` means absent, so a retry, a controller restart or a
speaker restart completes the withdrawal. A
failed or ambiguous delete stays pending with its original actor, reason and
operation ID, and its key blocks repair until the deletion is confirmed. A
pending blackhole withdrawal does not block FlowSpec admission or repair, and
the reverse.

A delete that rustbgpd refuses with `FAILED_PRECONDITION` found the route held
by another injection owner, or by none. prefixd never overrides the owner, so
the withdrawal stays pending: each reconciliation pass retries it and logs the
failure, `prefixd_reconciliation_runs_total{status="error"}` increases, and the
victim's key stays blocked. To resolve it, read the holder with `rbgp`'s local
route listing, which shows the owner. If it is another controller using this
POP's owner, stop that controller. If an operator or another tool added the
route, decide whether it should stay: to remove it, delete it on the speaker
with its own owner (or, deliberately, `rbgp`'s `--override-owner`). The next
pass then sees `NOT_PRESENT` and completes the withdrawal with its original
actor, reason and operation ID. Do not edit the withdrawal row.

Reconciliation compares the blackhole desired set with `list_blackholes` in a
stage separate from FlowSpec, so a failed read of one family never stops the
other. It runs when `blackhole.enabled` is true or the ledger holds a
blackhole. Only live, unexpired, enforced-origin intent of this POP with a
single owner and no pending withdrawal is repaired, with the safelist recheck.
A failed or partial read repairs nothing and gives no unknown-route verdict;
withdrawal cleanup continues. A route at a desired prefix whose next hop or
communities differ from the frozen route is replaced. A desired prefix that
also holds an unrecognized local row is reported as a repair error and left
alone. Recognized routes outside the ledger, including other POPs' routes,
routes of other injection owners, and every unrecognized row are logged and
counted in `prefixd_unknown_local_routes{kind="blackhole"}`, never modified.
One exception: a recognized route that exactly matches the frozen route
(prefix, next hop, communities and owner) of a terminal, enforced-origin
blackhole row of this POP, with no live row or pending withdrawal for the
prefix, was left behind by prefixd. Before dispatch, enforced reconciliation
rereads that exact prefix in the local table under the lifecycle lock and
rechecks the target binding and pass turn. If exactly one live local route
still matches the frozen route, prefixd deletes it under its recorded owner and
audits the deletion with the reason `orphaned after controller downtime`. An
absent route is already gone and writes no audit. A changed, foreign, expired
or ambiguous route is left untouched. A failed, partial or timed-out read
deletes nothing and reports the error; a timed-out read also skips the
remaining orphan candidates for that pass, while the rest of the pass still
runs. The route is retried from a new inventory on the next pass; the read is
bounded as a whole, including its pages, by the interactive speaker deadline.
Dry-run only reports the candidate. Overdue live
rows are expired through the normal withdrawal path first. The FlowSpec stage
sets `kind="flowspec"` for the unknown local rules it already logs.

### Injection lease

See [Failover, backup and restore](../how-to/failover-and-backup.md) for a
two-controller drill and recovery when the speaker holds more than the backup.

With `blackhole.leased` ([configuration](configuration.md#leased-blackholes)),
the controller holds one owner-scoped lease (rustbgpd ADR-0141), keyed on the
same owner as the [controller fence](../adr/042-controller-fence.md).
At startup `ListInjectionLeases(owner)` recovers a live generation and its
remaining milliseconds. A failed read, multiple rows, another owner's row
or a missing generation stops startup, even for a row with zero time left.
An empty listing or a valid row with zero time left gives prefixd no lease
to adopt. The sampled time sets the initial health countdown from the
adoption request start, rounded up for display; it does not set the renewal
interval or TTL bound. Every leased add
returns the owner's live generation, which prefixd holds in memory. A
dedicated task sends `RenewLease(owner, generation, lease_seconds)` about
every `lease_seconds / 3`, each with that interval as its deadline. It takes
no lifecycle mutex and no database access, and it is not gated by the
controller fence: renewal only extends routes this owner already holds and
can never add or resurrect one, so a database outage that puts the controller
in standby does not let leased blackholes lapse mid-attack. Renewal is
bounded, not unbounded: one margin after the latest `expires_at` of the rows
this owner holds, from the last successful read or leased write, it stops so
the speaker removes them within one more lease. At startup, before the first
renewal, an enforced controller seeds the bound from the stored active leased
rows: a future latest expiry uses the margin, an already-past latest expiry
stops renewal at once, and an empty set stops renewal until a read or leased
write confirms active intent. Reads after startup keep the margin above, so the
bound does not reset on restart. A standby seeds the same way and reads leased
intent independently. Its last read can still show the pre-deferral deadline
([ADR 003](../adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)).
Adds, deletes and re-adds stay fenced. A reply past the deadline counts as a failed renewal.
An in-time reply for a superseded generation records its RPC outcome but cannot
restore the held lease. In dry-run the
controller never renews, because `RenewLease` is a speaker mutation; health
reports the lease as `not_renewing`, and routes left by an enforced run lapse
within one lease.

The same owner read also confirms a lapse off the request path. A bounded,
single-flight read runs beside the renewal and restart loops at the earlier of
a full lease since confirmed live proof or the sampled remote deadline, and
retries unresolved observations at a bounded cadence. It runs only for an
active controller or a renewing standby; a standby stopped at its TTL bound
remains `standby` and performs no owner reads. It never blocks renewal,
restart detection, health, doctor or scrape, and rechecks a positive sample
while stopped or overdue. A matching positive row yields its remaining
milliseconds and a positive countdown measured from the monotonic request start,
conservatively allowing for wire rounding, with display seconds rounded up.
That updates remote evidence only: it returns the state to `live` while
renewal is healthy, or `renewal_failing` when renewal failed, but unlike a
successful renewal or leased add it does not refresh local live proof or
`renew_until`, append attempt history, clear overdue, or change renewal
eligibility. A later check is due at the earlier of local proof age and the
new sampled deadline, so a positive sample consumed in transit reports
`unknown` with null remainder until another read resolves it, never expiry. A
renewal can shorten a deadline and replaces the sample; a
leased add guarantees at least its requested duration, not an exact deadline.
A rounded zero is never proof.

The state contract distinguishes current positive evidence (`live` with a
positive countdown, or `renewal_failing` when the last renewal failed and
positive time remains), an elapsed estimate awaiting confirmation
(`estimate_lapsed` with null remainder), a complete read confirming the old
held generation is dead (`expired` with zero), and failed, timed-out,
malformed, stale, unsupported or consumed evidence (`unknown` with null
remainder). For an already held pair,
matching zero, complete absence or a different pair confirms only the old
generation is dead; a health probe never adopts a replacement. At initial
recovery absence means `none`. On restart or definitive renewal refusal prefixd
keeps immediate invalidation and the fenced full re-add, retaining the lost
pair separately for confirmation before displaying `expired`; it does not wait
for a read to repair. A diagnostic read alone triggers no writes, clears no
retry ownership and does not bypass the TTL bound. Snapshot owner, speaker
binding, pair, fence tenure and observation revision before awaiting, discard
results overtaken by a same-generation add or renewal, restart, role change or
a newer sample, and invalidate stale evidence on handoff. Dry-run
`not_renewing`, stopped `standby`, disabled and GoBGP behavior are unchanged;
a standby may renew only within its own bound and never re-adds.

Alongside renewal, the same task runs an independent read-only `CheckLiveness`
probe every two seconds while a generation is held, with a two-second deadline.
A different nonzero process incarnation invalidates only the generation held
before that read and wakes the same full leased re-add. A concurrent add of a
new generation supersedes an older probe reply. A pending renewal cannot block
the probe, and its late reply cannot restore an invalidated generation. Equal,
zero, failed or timed-out reads do not refresh the lease's proof of
life or renewal health. The probe adds no speaker mutation and does not release
Graceful Restart replay holds. The background task remains enforced-only;
read-only probing and renewal stay available in standby, while re-adds stay
fenced. Unleased recovery still uses inventory polling.

`FAILED_PRECONDITION` from `RenewLease` means the generation is not live: the
lease expired or rustbgpd restarted. prefixd drops the generation and wakes
reconciliation at once for a full leased re-add of every active, enforced,
unexpired leased blackhole, with the safelist recheck and treating present
routes as missing. It retains the lost pair separately for confirmation and
reports `estimate_lapsed`, never `expired`, until a complete owner read
confirms the old generation is dead (`expired`) or fails (`unknown`). A leased
add that returns a different generation, and a
read showing one of this owner's rows with `lease_remaining_ms` 0, trigger
the same re-add. Startup always runs one: each add joins a live lease, which
is how a restarted prefixd adopts the routes it left. A re-add that does not
complete stays pending for the next pass. Lease expiry removes rustbgpd's
local intent only and is not a prefixd withdrawal; the rows stay active until
their TTL, an unban or an operator withdraws them.

With `bgp.rustbgpd.leased_flowspec`
([configuration](configuration.md#leased-flowspec)), FlowSpec rules use the
same lease: `AddLeasedFlowSpec` for rules recorded under the owner, never
`AddFlowSpec` after a failure, and `DeleteFlowSpec` with the recorded owner
and never `override_owner`. The FlowSpec read sets each rule's owner from
`injection_owner`, so a desired rule matches only under its recorded owner,
and drops leased rows with `lease_remaining_ms` 0 as lost. Another owner's
rule at a desired match is a repair error, counted as unknown and never
touched. A requested re-add is taken once per pass and applied by both
stages: the FlowSpec stage runs first, then the blackhole stage. A loss that
the blackhole stage detects later in the same pass, such as an expired row,
forces the blackhole re-add at once; that re-add adopts the new generation
and requests another pass immediately, which re-adds the FlowSpec rules.

At startup, the ledger check compares the speaker's rules and routes under
this controller's injection owner with the POP's active rows and pending
withdrawals. A blackhole route that exactly matches a terminal, enforced row of
the POP is also explained: it is a leftover for reconciliation's orphan
cleanup. If the first read finds an owned rule or route the ledger cannot
explain, startup re-reads the active rows, then the pending withdrawals, once.
The fresh ledger must pass the same lease-setting checks as the first read,
and startup refuses only for what it, or a terminal leftover, still cannot
explain. A failed re-read refuses startup. A rule committed by another
controller is accepted if it is committed by the time of the re-read.

Lease recovery, adds and renewals are part of the minimum controller
contract. `scripts/test-rustbgpd.sh` runs the leased lifecycle for blackholes
and FlowSpec (add and renew, a prefixd restart within the lease, expiry after
prefixd stops, and a rustbgpd restart) against each pinned release. Refusal of
an older daemon is covered by the adapter's startup tests.

### Export evidence

Each step of this ladder is separate evidence, and none implies the next:

| Step | What shows it | Backends |
| --- | --- | --- |
| Desired intent | An active row in prefixd's database | All |
| Local RPC acceptance | A successful add | All |
| Retained local intent, or accepted local RIB | The reconciliation read-back | rustbgpd (retained intent), GoBGP (accepted RIB) |
| Committed to a peer's Adj-RIB-Out | Mitigation detail `export_evidence`, `committed` | rustbgpd, blackholes and FlowSpec |
| Router receipt and installation | Not observed by prefixd; the [FRR receipts](qualification/blackhole-frr-2026-10-19.md) are lab evidence only | None |
| Router enforcement | Not observed | None |

After the blackhole stage, reconciliation reads rustbgpd's
`InjectionService.BatchListPathExportDispositions` for this POP's active,
enforced-origin blackholes (the stage's repair candidates), keyed on host
prefix and `path_id` 0. Active, unexpired FlowSpec rules of this POP, excluding
those recorded as dry-run, use `BatchListFlowSpecExportDispositions`. A walk
can mix global and VPN rules of either IP family. Each key uses the exact
`AddFlowSpec` family and canonical components, including source prefixes and
ports, ICMP type and code, and TCP flags, plus the RD for VPN rules. An untagged legacy `origin_mode: null` remains
unknown; export observation does not infer the rule's admission mode. A
controller running in dry-run still observes these retained rules: its current
mode cannot prove earlier speaker state is absent. Observation announces,
withdraws and renews nothing. Follow the
[mode-change guidance](../how-to/upgrading.md#mitigation-origin-mode) when
changing modes. Scrubber scope checks remain separate.

Both kinds share one rotating order and a 10-second budget per pass. The
earliest unread mitigation in that order chooses the next batch's kind.
Each page holds up to 1,000 entries. A found key costs one entry per listed
peer, and a key that is absent, rejected or has no peers costs one. A key's
peers can span pages. Even when `ListNeighbors` shows no Established peer, the
batch reads still check local presence and export membership.

prefixd sizes each walk to fit one page. With `R` rows per key, a walk takes
`max(1, floor(1000 / R))` distinct keys, never more than 1,000. `R` is the
larger of the pass's `ListNeighbors` peer count and the longest peer list a
complete walk earlier in the same pass returned for a found key. Until either
is known, for example when the session read failed, the walk takes one key.
So a walk is one page while `R` covers the roster, or one key across
`ceil(R / 1000)` pages when more than 1,000 peers are listed. A walk is never
published in part. A pass with `N` keys takes about `ceil(N / keys per walk)`
RPCs; with one configured peer and 1,050 distinct FlowSpec rules, that is two
RPCs without retries. Twenty configured peers take 50 keys a walk, so 1,000
rules take 20 RPCs. When the budget ends first, the walks that finished are
published and the next pass starts at the first unread mitigation.

A page bounds rows, not time. For each kind, prefixd measures elapsed time per
listed row on every complete walk. A cutoff sets a lower bound of the
elapsed time divided by the estimated rows (keys times `R`). Without a fixed
latency estimate, prefixd targets 2.5 seconds at the measured rate. If only
one size has completed and that size would repeat, prefixd can probe up to
twice as many keys when the remaining time allows it. With a session roster,
a complete page that still fits the 2.5-second target keeps its full size.

To distinguish request latency from row cost, prefixd compares a complete
walk with the previous one or a saved earlier sample. It estimates
`fixed latency + rows × row cost` only when the smaller sample has at most
three quarters as many rows as the larger one. With positive fixed latency,
unless the fast-page rule applies, the row budget is the smaller of 2.5 seconds
and the remaining time less fixed latency and a margin for jitter (5% of
remaining time or 100 ms, whichever is greater). The limits are still one
key to one page. A single key can span pages.

If a multi-key walk that the fit predicted would finish times out, prefixd
discards the fit and earlier cutoff bounds. It takes the higher of the last
complete measurement and this timeout's lower bound. This keeps the cost of
a short, unfinished tail from limiting later page walks. A one-key tail does
not invalidate the fit. A walk that completes in less than three quarters
of its predicted time starts a new pair of samples. Restart clears all timing
history. A new pass has a fresh budget, so a late cutoff need not make the
next pass's first walk smaller.

In a controlled example with 1,000 rules, 20 peers, three seconds per request
and negligible row cost, steady passes refresh 150 rules instead of three
with elapsed time per row alone. This is not a minimum. After a cost change,
a pass can refresh nothing while prefixd relearns the cost. If even one key
cannot finish in ten seconds, every unread key keeps its budget-exhausted
cause and counts in `flowspec_errors` or `blackhole_errors` with
`budget_exhausted` set.

In one controlled example with 1,000 rules, 20 peers and a failed session read,
the first walk of each pass learns the peer count. A ten-second pass budget
with a fixed 3 s latency per request refreshes 101 rules; at a fixed 5 s or
more it can refresh only 1 to 2 keys until a session read succeeds. These
counts are one example, not a minimum, and the 5 s count includes a possible
deadline tie.

A cutoff fails the unfinished walk and marks unread keys as over budget.
A failed or cut-off read degrades health and marks that rule's warning from
the last successful read `retained: true`. A warning is also `retained: true`
when its ownership tenure ended, the candidate inventory failed in the current
tenure, or one of that rule's listed Established peers changed state or
restarted. Only fresh (`retained: false`) warnings produce the
`*_export_unexported` health reason, even when another rule makes the family
`historical`. The unexported gauges and the alert exclude failed reads and
earlier ownership tenures, but do not compare peer sessions: after a peer
change, a warning stays counted until the next pass. The pass keeps the result
in memory. The mitigation
detail API, health detail and metrics read that snapshot and never call the
speaker. Health compares each listed Established peer with its existing fresh
session read: if that peer is now missing, disabled, not Established or held
down by a latch or unknown admin state, or its current session age is clearly
younger than the evidence age (allowance toward continuity of two seconds plus
the peer read time, for rounding, clock differences and read latency), that
rule's evidence is stale, marks its warning `retained: true` and uses the same
historical degradation treatment; when the backend reports no session age only
current state is used, so a short flap between passes is not visible. A short
flap can therefore leave health degraded until the next pass. The read is
observation only: it sends no route mutation and adds no writer behavior, and a
standby controller reads nothing because it runs no reconciliation.

Losing controller ownership marks retained evidence as `historical` in detail
and health responses without discarding peer rows or their observation time.
Regaining ownership alone does not make those observations current. A failed
refresh keeps historical rows and their original timestamp while reporting the
new read error; a fresh complete read, including `no_local_route`, replaces
them. Observations spanning a loss of ownership are discarded even if the
controller regains ownership before the read returns. Health stays `standby`
without ownership and becomes `degraded` after regain while evidence remains
historical. The interface labels historical rows without a current green
export claim. No route mutation behavior changes.

prefixd requests all configured addressed peers from rustbgpd. Its public
`peers` list keeps one row per Established peer:

- `committed`: the route is in that peer's Adj-RIB-Out, committed to its
  outbound path. BGP carries no acceptance signal, so this does not mean the
  peer received, accepted, installed or enforces the route. Operator text
  never calls it installed or enforced.
- `withheld`: not exported to that peer, with a bounded `reason`
  (`export_policy`, `family_suppressed:<reason>`, `family_not_negotiated`,
  `not_selected`, `outbound_prefix_limit`, `exact_export_rejected[:<reason>]`
  or `export_rule`) and the export explain ladder's `explain_code`.
- `pending`: export has not settled (`selection_deferred`, `outbound_resync`,
  `orf_pending` or `not_yet_committed`).

The export RPC reports `not_established` rows for managed addressed peers
without an Established session. prefixd partitions those into
`not_established_peers`, outside disposition counts and warnings. This membership
survives a failed separate session read. The nullable `state` is enriched only
from an exact matching non-Established session; conflicting or unavailable FSM
observations leave it null. A successful session read also supplies unbound
`interface:*` neighbors awaiting discovery, unless the export roster already
contains a bound address on that interface. The two reads are separate snapshots.
For an absent local route, only the optional session snapshot supplies this
list. A failed refresh keeps the list from the last successful export read;
null means membership was not observed.

Reconciliation uses the 1,000-row batch RPCs for both blackholes
(`BatchListPathExportDispositions`, rustbgpd 0.80.0) and FlowSpec
(`BatchListFlowSpecExportDispositions`, 0.83.0). Each listed peer can cost
one export explanation per key. The single-key RPCs request 100 peers per
page: scrubber scope checks use `ListFlowSpecExportDispositions` (0.80.0);
`ListPathExportDispositions` (0.79.0) has no production caller in prefixd.

Since 0.80.0 the export fence checks the requested route, the Established
peer roster (including flaps), export policy, its datasets and outbound
settings, and the managed roster with `include_configured`. A batch checks
every requested key, including changes in presence. An unrelated route
UPDATE alone does not abort the read. A dataset refresh or outbound encoding
change during evaluation can abort even the first page. Single-key reads
also discard all pages and restart at most once. Only on a first page does
`NOT_FOUND` mean the key is absent.

The opaque continuation token binds the ordered keys, `include_configured`
and the daemon's version checks. There is no separate `page_version` on
these RPCs. `ABORTED` discards all pages and allows one restart within the
same budget. A second abort, RPC failure (including `NOT_FOUND`), repeated
token, malformed peer row or missing key fails the whole walk. Only a complete
walk can report `found=false` without a key error as `no_local_route`.
A key error fails that key alone. A found key with no peer rows is an
observed empty result. GoBGP reports `unsupported`.

When a published pass has any warning or read error, it logs one `export
observation summary` warning in place of per-rule warnings with `prefix`,
`kind`, `reason` or `error`. Its fields:

| Field | Value |
|---|---|
| `mitigations` | Blackholes and FlowSpec rules chosen for the pass, including keys a cutoff left unread. This is the candidate count, not the number observed, so do not read it as coverage |
| `committed` | Keys a complete read showed committed to at least one peer |
| `all_down` | `true` if the pass's session read found no Established FSM; omitted if that read failed or was unsupported |
| `blackhole_reasons`, `flowspec_reasons` | A JSON object of warning reason to count, keys sorted, as a string; `{}` when none. For example `{"no_established_peer":1050}`. Counts every warning the published evidence holds, including one kept from the last complete read when this pass's read failed or was cut off, so a key can count in both its reason and its errors |
| `blackhole_errors`, `flowspec_errors` | Keys whose read failed, including cutoffs |
| `budget_exhausted` | `true` if the budget ended the pass |

A clean pass logs nothing. A pass whose fence epoch changed is not published
and logs nothing either. `all_down` comes from a separate session read, so a
peer can come up between reads: `all_down=true` with a nonzero `committed`
means the export rows saw that peer. The export rows decide dispositions.

An observed blackhole committed to no Established peer, because every listed
peer is withheld or pending or none is Established, is exported to no router.
Health detail lists it under `speaker.blackhole_exports.unexported` with a
bounded reason and degrades `status`; `prefixd_blackhole_unexported{reason}`
counts it and the shipped `PrefixdBlackholeNotExported` alert fires after five
minutes. Evidence retained from before the controller last lost ownership
stays in health marked `historical`, but the gauge does not count it until a
fresh complete read. A speaker export policy that denies the route shows as
`withheld` with reason `export_policy` and explain code `policy_denied`, and
`detail` names the policy. prefixd exposes no RPKI-specific reason. From rustbgpd
0.87.0 an RPKI-Invalid export filter can cause this for prefixd's blackholes;
earlier versions pass them (see [RPKI filters](#router-and-speaker-requirements)).

FlowSpec evidence uses the same `export_evidence` shape and ownership-epoch
rules. It is keyed by the complete match, so rules sharing a destination but
using different source prefixes or ports remain separate. Health adds
`speaker.capabilities.flowspec_export` and `speaker.flowspec_exports`, with a
`rules` count, disposition counts, read errors, missing local rules and bounded
unexported reasons. Historical, failed, missing-local or unexported FlowSpec
evidence degrades health. A failed candidate-inventory read marks the set
unknown, preserving prior observations with a safe error and zero current
counts. Health and read-error metrics count all retained rules, or one
inventory-level failure before any keys are known; a complete inventory clears
that marker. GoBGP reports unsupported, and dry-run and terminal
mitigations carry no export evidence.

A failed refresh of either kind retains the previous complete peer rows and their
observation time, explicitly labelled as retained evidence while current
export is unknown. Its current disposition gauges count zero until another
complete read. FlowSpec has separate `prefixd_flowspec_export_peers{disposition}`,
`prefixd_flowspec_unexported{reason}` and `prefixd_flowspec_export_read_errors`
gauges; existing blackhole gauges keep their meaning. The shipped blackhole
alert remains blackhole-only. `not_selected` can mean a received FlowSpec rule
wins the same match key; `export_rule` groups the speaker's bounded suppression
codes. Neither reason nor a committed export proves router receipt or traffic
enforcement.

When every Established peer reports `pending` with `selection_deferred`,
prefixd reports the unexported reason `selection_deferred`: the speaker
accepted the route and holds it from selection after its restart, so it is
exported to no peer. Health stays `degraded` until export settles. On
supported daemons, prefixd's own blackholes and FlowSpec rules bypass
[Graceful Restart selection deferral](#rustbgpd-configuration), so they no
longer hit this reason; it remains decoded for any route the speaker does hold.
A held route is not a missing route: reconciliation repairs only routes absent
from the speaker's local RIB, so it neither re-adds nor retries one. Any other
pending reason, or a mix with `selection_deferred`, stays `pending`.

Changes to a requested route, the managed or Established peer set or export
settings can invalidate a continuation. Delivery progress remains live across
pages. The public evidence does not expose typed validation-deny details.

`tests/integration_rustbgpd_peer.rs` reads the dispositions from a released
rustbgpd peered with GoBGP over IPv4 and IPv6 unicast: `committed` for both
families, `withheld`/`export_policy`/`policy_denied` for a prefix the export
policy denies, a configured neighbor that never establishes reported as not
Established rather than withheld, and absence after the delete. The FlowSpec
peer fixture checks committed IPv4/IPv6 exact-match keys, then `not_selected`
when a received rule with the same full match wins selection.

### Router and speaker requirements

Over an IPv4-transport session, rustbgpd sends IPv6 blackholes to an eBGP peer
only when that neighbor sets `local_ipv6_nexthop`; without it the add succeeds
but the route is silently withheld. On eBGP, rustbgpd also replaces prefixd's
frozen next hop with its own (the session address, or `local_ipv6_nexthop` for
IPv6), so the router's import policy
must match BLACKHOLE (`65535:666`) and set a discard next hop itself. The
[FRR blackhole receipt](qualification/blackhole-frr-2026-10-19.md) shows both.
prefixd refuses `0.0.0.0` and `::` as configured next hops, which speakers
commonly read as next-hop-self, as `AddPath` does from rustbgpd 0.79.0: RTBH
needs the discard next hop that the edge routers map to null. A local row with
an unspecified next hop is reported as unrecognized, never adopted.

**RPKI filters.** A blackhole `/32` or `/128` under a covering ROA is
usually longer than maxLength, so it is RPKI-Invalid wherever it is
validated with an origin AS. Up to rustbgpd 0.86.0, rustbgpd stores
prefixd's injected routes as NotFound because they carry no AS_PATH, and its
own Invalid export filters pass them. From rustbgpd 0.87.0, rustbgpd
validates locally injected empty-AS_PATH routes against its own AS, so its
Invalid export filter withholds such a blackhole; prefixd reports it in
[export evidence](#export-evidence) as `withheld` with reason
`export_policy` and explain code `policy_denied`, and
`PrefixdBlackholeNotExported` fires after five minutes if no peer gets it.
FlowSpec rules are not affected: their export policy still sees NotFound.
This version behavior comes from rustbgpd's 0.87.0 release notes; the
[RPKI blackhole receipt](qualification/blackhole-rpki-frr-2026-10-20.md)
predates the change and shows receiver behavior at rustbgpd 0.79.0 and
FRR 10.7.1.

A receiving router also validates the route with the speaker's AS as origin;
a policy there that drops RPKI-Invalid before it accepts BLACKHOLE drops
every blackhole silently: the add succeeds and nothing reaches the edge. A
filter on a downstream router does not show in prefixd export evidence.

Match BLACKHOLE (`65535:666`) ahead of any filter that drops Invalid, or
exempt the RTBH sessions, on every validating hop: the speaker and every
receiving router. In rustbgpd, the first matching statement wins inside a
policy definition, while a permit continues to the next policy in an export
chain. Add a BLACKHOLE permit before the Invalid deny inside each policy
definition that drops Invalid, and make sure no later policy in the chain
denies BLACKHOLE; a standalone BLACKHOLE permit policy placed earlier in the
chain does not bypass a later Invalid deny. For example, in a policy that
drops Invalid routes, add the permit before the deny, then test one ban end
to end:

```toml
[[policy.definitions.reject-rpki-invalid.statements]]
match_community = ["BLACKHOLE"]
action = "permit"

[[policy.definitions.reject-rpki-invalid.statements]]
match_rpki_validation = "invalid"
action = "deny"
```

## Remaining backend work

Both readable adapters have shared contracts, released-daemon CI, secure
profiles, restart recovery and durable withdrawal cleanup. Optional observation
and health availability metadata are implemented.

Vendor forwarding qualification and a complete desired/acknowledged announcement
ledger remain open. A write-only backend needs
verified reconciliation and restart replay before shipping. ExaBGP, a generic
HTTP shim, exec transport and runtime plugin loading are not supported today.

## Contributor and certification gates

Custom `RepositoryTrait` implementations must provide the strict
`expired_mitigation_inventory` boundary. The legacy required expiry method remains
available, but the new boundary reports unsupported until explicitly implemented.

Add an adapter module, its config subsection, and a factory entry. Implement required writing and explicitly opt into supported observers. Test exact RPC
or transport payloads, authentication, transient and permanent failures, rule
identity, replacement, repeated delete, both families, and action read-back.
Run against a pinned real daemon before calling the adapter supported. Record
router evidence separately and include restart/TTL behavior in the release gate.

The existing `gobgp` health field and `apipb` export remain compatibility
surfaces. They do not select the active backend. Production write-only adapters
remain gated on the durable announcement ledger and verified recovery semantics.


## Readable backend qualification

`tests/common/speaker_contract.rs` contains the shared async lifecycle oracle used
by Mock, GoBGP and rustbgpd. It checks complete local inventory cardinality,
canonical IPv4/IPv6 destinations, optional protocols, eight destination ports,
exact discard/police actions, duplicate announcement/withdrawal, action replacement
and re-announcement. The ordinary Rust test suite includes a deliberately broken
Mock reader whose missing actions must fail that oracle with a useful diagnostic.
A readable third-party adapter can call `run_readable_contract(&adapter)` against
an isolated empty speaker; unsupported observation must not be faked as an empty
inventory. Peer transitions and process restart require backend-owned fixtures.

Run the real fixtures on Linux with Docker:

```sh
scripts/test-gobgp.sh
scripts/test-rustbgpd.sh
```

The GoBGP fixture pins image digest
`sha256:42b8d0017237e388c55936efe1f23632365b24a31751f6e8815f93e12c4d18c2`
and verifies the binary reports 4.10.0. Raw and API end-to-end tests create their
own containers and reserve ephemeral loopback listeners; they ignore ambient
speaker endpoints. Readiness, raw streams and peer convergence are bounded.
Optional `PREFIXD_TEST_CPUSET` applies to the fixture containers.

The GoBGP peer case observes actual dual-family receipt and withdrawal, checks
session continuity, forces a received route to win over an existing local path,
and verifies the local reader still returns that nonselected local path. It also
checks peer loss and recovery after a real process restart using the original
clients. A separate restart case rebuilds GoBGP state through the real reconciler
without deleting unrelated local rules. Existing rustbgpd TTL and same-client
restart cases remain in its released-image matrix. CI retains logs on success
and failure; an unavailable image or daemon fails qualification.

The separate `integration_rustbgpd_peer` target adds a pinned rustbgpd↔GoBGP
fixture. Both speakers use BGP port 179 inside separate containers on a uniquely owned bridge.
Only their RPC ports are published to ephemeral host-loopback ports; neither
speaker targets the host's BGP port. Both sides negotiate
only IPv4/IPv6 FlowSpec. Its raw received-route checks cover exact discard and
police actions, withdrawal/re-announcement and preservation of unrelated local
intent. An explicit lab import policy prefers the GoBGP candidate, so the test
also checks real selected peer rows against nonselected synthetic local rows
and the production local reader. It runs through `scripts/test-rustbgpd.sh` for
each pinned rustbgpd release; source presence alone is not a successful run.
The peer restart case preserves desired rows and the client endpoint, verifies
lost local and peer receipt, then checks exact dual-family recovery, a quiet
subsequent poll and durable withdrawal cleanup.

These tests observe local acceptance and daemon-to-daemon BGP receipt. They do
not establish router enforcement or vendor forwarding. Receipt in a real
router's FlowSpec table is checked separately for each speaker against FRR by
the [FlowSpec interop lab](../../lab/README.md#flowspec-interop-lab-maintained);
that is also control-plane evidence only. ExaBGP and other
write-only backends are not qualified by this readable suite.

## Scoped VPN FlowSpec

rustbgpd 0.88.0 supports both VPN families. prefixd reads families 13 and 14
only for registered scopes, including retained intent and pending withdrawals.
GoBGP returns a typed unsupported-scope error before any VPN RPC. Scope
identity and RT snapshots survive withdrawal/recovery; no refused VPN operation
falls back globally. The current action slice covers discard, police, manual
destination DSCP marking, and guarded target-IP and VRF redirect diversion;
source-only rules support discard and police only. [The operator procedure](../how-to/vpn-flowspec.md) records
source-only safeguards. Receiver action installation, forwarding and packet
marking remain separate qualification for every action. These controller paths
do not establish router installation or enforcement.

### VPN marking boundary

rustbgpd VPN destination rules support one typed traffic-marking action with
DSCP 0–63. Read-back must account for the matching raw `0x8009` extended
community and all scope RTs exactly. Marking plus rate-limit or additional
unmodelled attributes fails observation rather than becoming a partial rule.
GoBGP refuses VPN scope before an RPC. Global and source-only marking remain
refused. These are controller/encoding semantics; receiver packet marking
needs a dated platform receipt.
