# ADR 023: Drive rustbgpd over gRPC Instead of Embedding Its Crates

## Status

**Amendment, 2026-12-26 (0.90.4).** Compose ships rustbgpd 0.90.4; the minimum
stays 0.88.0, and 0.88.0, 0.90.3 and 0.90.4 are qualified. See
[the amendment](#amendment-ship-rustbgpd-0904-keep-the-0880-minimum).

**Amendment, 2026-12-26.** Compose ships rustbgpd 0.90.3; the minimum stays
0.88.0, and 0.88.0 and 0.90.3 are qualified. See
[the amendment](#amendment-ship-rustbgpd-0903-keep-the-0880-minimum).

**Amendment, 2026-12-25.** Compose ships rustbgpd 0.90.1; the minimum stays
0.88.0 and 0.88.0 and 0.90.1 are qualified. See
[the amendment](#amendment-ship-rustbgpd-0901-keep-the-0880-minimum).

**Amendment, 2026-12-24.** Compose ships rustbgpd 0.90.0; the minimum stays
0.88.0 and 0.88.0 and 0.90.0 are qualified. See
[the amendment](#amendment-ship-rustbgpd-0900-keep-the-0880-minimum).

**Amendment, 2026-12-22.** Compose ships rustbgpd 0.89.1; the minimum stays
0.88.0 and both are qualified. See
[the amendment](#amendment-ship-rustbgpd-0891-keep-the-0880-minimum).

**Amendment, 2026-12-20.** After prefixd 0.30.0, the rustbgpd 0.88.0
minimum replaces the VPN family probe described below. Scope registration
is local and has no RPC deadline. The ordinary and guarded inventory reads
still have deadlines and can fail during a startup selection release.

Accepted; refreshed 2026-10-18. Updates [ADR 001](001-gobgp-sidecar.md).
The minimum controller version rose to rustbgpd v0.79.0 on 2026-10-20, to
v0.80.0 on 2026-10-26 and to v0.81.0 on 2026-11-02.
GoBGP remains supported under [ADR 025](025-pluggable-speaker-backends.md).

## Date

2026-09-28

## Context

The roadmap proposed embedding rustbgpd's RIB and transport crates into
prefixd. Those runtime crates are private, unpublished implementation details;
peer orchestration is daemon-owned. rustbgpd's embedding guidance recommends
controlling the separate daemon through its gRPC API (Shape A).

The existing `FlowSpecAnnouncer` boundary isolates policy callers. Backend
selection, configuration, health naming, CLI/frontend consumers, deployment
assets and tests must agree on the selected backend. Changing the adapter does
not erase those callers.

Controller and speaker failures are independent. A separate speaker can keep
advertising after prefixd exits. Application TTL enforcement needs running
reconciliation; neither injection API supplies a controller expiry lease.
Speaker session loss can clear routes, subject to configured restart retention.
See the corrected [ADR 003](003-fail-open-ttl.md).

## Decision

Add a rustbgpd daemon adapter over gRPC behind `FlowSpecAnnouncer`. rustbgpd is
the preferred integration target; GoBGP remains a maintained choice. Normal
builds and example deployment now prefer rustbgpd, with GoBGP selectable in the
same controller image. Do not embed private runtime crates or remove GoBGP code.

The relevant controller message fields were checked against `v0.79.0` on
2026-10-20:

| Trait operation | rustbgpd API and required semantics |
|-----------------|------------------------------------|
| `announce` | `InjectionService.AddFlowSpec`: upsert with created/replaced/unchanged outcomes |
| `withdraw` | `InjectionService.DeleteFlowSpec`: opt into `allow_missing` and check the outcome |
| `list_active` | `RibService.ListFlowSpecRoutes`: select `received_peer_address = "0.0.0.0"` and require `received_view`, including empty tables |
| `session_status` | `NeighborService.ListNeighbors`: map observed states and reject stale observations |

Read retained local injection intent rather than selected Loc-RIB rows: a
received candidate can out-select a local rule without deleting it. Build
protobuf match components in destination/protocol/destination-port order.
Traffic rate is floating-point bytes/sec, while prefixd policy uses bits/sec;
zero encodes discard. Malformed or unsupported fields must not be dropped.

Authentication, validation and transport failures remain errors. A successful
mutation acknowledges the documented local stage. An advertised view describes
outbound admission, not router receipt, installation or enforcement.

Reconciliation remains polling-based (ADR 011). Pushed event subscriptions and
batch injection are not prerequisites. Generic write-only speakers require the
capability and durable-ledger work in ADR 025 before they can be enabled safely.

## Controller contract and qualification

rustbgpd's ADR 0139 inventories the scoped IPv4/IPv6 controller boundary:
Add/DeleteFlowSpec and selected, retained local-intent and committed advertised
listing modes. Existing pre-v1 compatibility rules apply during 0.x. This does
not promote receive-side diagnostics/validation, `Config.flowspec`, or general
GR/LLGR guarantees into that controller contract.

The release gate for the controller promotion is resolved: v0.79.0 contains
ADR 0139 and adds the injection lease (rustbgpd ADR-0141). It became the
minimum controller version and qualification pin on 2026-10-20. On 2026-10-26
the minimum rose to v0.80.0: scoped peer identity requires interface-scoped
export and peer rows, which v0.79 omits. The pin was then v0.80.1, whose
proto is byte-identical to v0.80.0. On 2026-11-02 the minimum rose to v0.81.0:
scrubber diversion uses its guarded FlowSpec mutations, which v0.80.x answers
with `UNIMPLEMENTED`. The current qualification pin is also v0.81.0. prefixd
reads the daemon version from `GetHealth` at startup and refuses an older or
unreadable one. The immutable image identities live in
[the release fixture](../../tests/fixtures/rustbgpd/releases.json). CI runs
local lifecycle/TTL/restart checks on the pin and checks that startup refuses
the released v0.80.1 image. Owner-only UDS
and verified client-certificate mTLS are implemented. Both secure deployment profiles have
[dated qualification](../reference/qualification/speaker-profiles-2026-10-18.md).
This does not qualify router enforcement.

Pin the exact released daemon used for deployment qualification and review its
contract and changelog on upgrade. The proto, generated clients, tonic/prost,
GoBGP tests and public compatibility exports remain maintained while both
backends are supported.

Qualification requires real-daemon lifecycle, TTL withdrawal and restart recovery.
Router evidence is separately attributed. Unit/fake-RPC tests do not establish
router enforcement. Supported transports and their bounds are documented in
[speaker backends](../reference/speaker-backends.md).

## Consequences

prefixd gains another speaker without taking ownership of a BGP runtime. It
also takes on a second adapter and protocol pin to maintain. Preferring rustbgpd
preserves operator choice.

Framework migration is deferred under
[ADR 026](026-facelift-framework-scope.md); it must not obscure adapter
qualification or change authentication/configuration behavior here.

## Follow-ups

Polling reconciliation repairs missing rules and supported discard/policing action
drift under the single-controller, exclusively administered target contract.
Stronger announcement acknowledgements, a full desired/acknowledged ledger, and
ownership of indistinguishable external same-match rules remain separate work.
The [roadmap](../../ROADMAP.md) also retains separately qualified router enforcement
and durable write-only recovery.

## Amendment: paged FlowSpec inventory reads

**Status:** Accepted 2026-12-07 (proposed 2026-12-05). It changes how the
`list_active` row above and the guarded inventory read retained local intent.
The rest of the decision stands, and v0.83.0 stays the minimum daemon.
rustbgpd v0.86.0 is the first release that pages `ListFlowSpecRoutes`; the
proto pin follows its release assets, and CI qualifies both v0.83.0 and
v0.86.0.

### Context

`ListFlowSpecRoutes` returns a family's whole local-intent view in one
response. A large rule set approaches the client's gRPC message limit.
rustbgpd v0.86.0 adds opt-in paging: `page_size` and
`page_token` on the request, `next_page_token`, `total_count` and
`page_version` on the response. Pages clamp at 1000 rows. A request without
`page_size` returns the whole view, and a daemon that predates paging ignores
it. A bad or foreign token returns `INVALID_ARGUMENT`; a change between pages
returns `ABORTED`. In v0.86.0 one page version covers the whole FlowSpec
table, not one family or rule. Each of these advances it and so aborts a
multi-page walk: any local FlowSpec inject or withdraw, prefixd's own included;
a FlowSpec selection change from any peer; `PeerUp`, `PeerDeleted` and
`RebindPeer` for any peer; and `ExpireInjectionLeases`. With `rfc9117`
validation on, unicast churn that covers a rule's destination can also abort a
walk even when no visible FlowSpec rule changed, and a broad flap can keep
doing so.

### Decision

**Walk.** The ordinary reader (`list_active`) and the guarded inventory share
one walk. For each family it requests `page_size` 1000 with an empty token and
follows `next_page_token` until it is empty. A walk covers one family, because
the token binds the view, peer and family. Families are read in turn, as
before, and the inventory claims no snapshot across families. Every page must
acknowledge the received view, as a single response does today, and must carry
the first page's `page_version`; once a walk is paged, a page without one
fails the read, and only an unpaged whole view may omit it. A token seen
earlier in the walk, or any page error, fails the read. The blackhole walk
applies the same page-version rule. Neither reader returns or reconciles a partial set.

**Retry.** `ABORTED` discards the collected rows and restarts the family's walk
from an empty token. A walk makes at most 3 attempts, with a jittered backoff of
50-100 ms and then 100-200 ms between them. The bound matters because a broad
flap can abort every attempt; the read then fails instead of spinning. Other
errors keep their existing handling: the ordinary reader's per-call retry of
`UNAVAILABLE` and `DEADLINE_EXCEEDED`, and no retry in the guarded reader.
There is no configuration option.

**Deadline.** One deadline covers every page, attempt and backoff of a family's
walk. The ordinary reader keeps its durable call budget, 3 attempts of 30 s, so
a walk ends within the 90 s one family's single response could already take.
The guarded reader keeps `GUARDED_RPC_DEADLINE` (3 s), its existing bound per
family, because the scrubber controller reads it on lifecycle paths. Paging
therefore does not lengthen either reader's worst case. When the attempts or
the deadline run out, the read fails through the reader's existing error path;
it never returns an empty inventory.

**Count check.** At the end of a walk the collected row count must equal the
last page's `total_count` whenever a page carried a token or `total_count` is
above zero. A reply with `total_count` 0 and no token is complete: the view is
empty, or the daemon predates paging and returned the whole view. That is how
one code path reads v0.83.0 without version gating. A paging daemon that
reports 0 for a nonempty single page looks the same as an older daemon, and is
accepted as one.

**Live status.** A row's `pending` flag is live status that `page_version`
does not fence. Neither reader uses it. A future consumer must not treat it as
consistent across pages.

**Probe.** The VPN capability probe sends `page_size` 1. It needs only the view
acknowledgement and ignores the token. `INVALID_ARGUMENT` still means the scope
is unsupported. An older daemon ignores `page_size`, so the probe reads the
whole view there, as it does today.

**Blackhole read.** The unicast blackhole reader (`ListReceivedRoutes` for
neighbor `0.0.0.0`, one family per walk) sets `accept_releasing` on every page.
After a restart with selection deferral, rustbgpd holds every route-page read
that does not opt in while that family's deferred unicast selection publishes,
whatever the read's scope. On a full table that hold can outlast the read's
deadline. Injected routes sit in the local Adj-RIB-In, which the release does
not publish, so an opted-in read of them is complete. `selection_release` is
information only: a releasing family never makes the read incomplete, skipped,
failed or retried. `ABORTED` still fails the blackhole walk without a retry, as
before, because the opt-in changes only the hold and the next pass reads again.
The reader never sets v0.86.0's `live_paging`: a live walk can miss a row added
behind its cursor, so every page stays under the version fence.

### Consequences

A rule set larger than one response can be read. Only a family above 1000
rules is paged, and only a paged walk can be aborted. During attack churn,
when prefixd itself is adding and withdrawing rules, during a session flap, or
under `rfc9117` churn, such a read fails more often than before. That is an
observation error that fails closed, and the next pass reads again.

FlowSpec reads are also held during a rustbgpd startup selection release, and
were before this amendment. rustbgpd holds every read that does not opt in
while a family's deferred unicast selection publishes, and
`ListFlowSpecRoutes` has no `accept_releasing` opt-in. After a rustbgpd
restart on a full table, `list_active`, the guarded inventory (3 s per family)
and the VPN capability probe (3 s) can wait out their deadlines and fail
closed. The fix needs a FlowSpec opt-in in rustbgpd; until then prefixd fails
closed and reads again on the next pass. A large table on a slow daemon can exceed the
guarded reader's 3 s bound, which fails closed. The rustbgpd v0.86.0 fixture
lane reads a three-page inventory and restarts a walk the daemon aborts between
pages; the v0.83.0 lane reads the same inventory as one unpaged reply.

## Amendment: the configured CA is the only trust anchor

**Status:** Accepted 2026-12-10. It changes how the `https://` client chooses
the CAs that verify the speaker. The rest of the decision stands.

### Context

The client loaded the system CA store and added `ca_cert_path` to it. An
operator who set a private CA for the route-control channel therefore still
trusted every public CA in the store, and a public certificate misissued for
the speaker's hostname was accepted on the channel that adds and withdraws
FlowSpec rules.

### Decision

**Trust.** With `ca_cert_path` set, its certificates are the only trust
anchors, and the system store is not loaded. `SSL_CERT_FILE` and
`SSL_CERT_DIR` have no effect on this channel then. Without `ca_cert_path`,
the client uses the system store, and a store that loads no certificate is a
configuration error that `prefixd --check` and startup report. This replaces
the "`ca_cert_path` alone is not enough" note in
[ADR 035](035-directory-group-mapping.md): a valid `ca_cert_path` is now
sufficient on its own.

**Never unverified.** No configuration connects without verifying the
speaker's certificate chain and hostname. An empty or unreadable trust source
refuses the configuration; it never falls back to an unverified connection.

**Rotation.** The CA file is read once, when the controller connects at
startup. Reconnects reuse the loaded trust anchors, so a replaced CA file takes
effect when the controller restarts, not when the channel reconnects. Stage a
CA rotation so the file holds both the old and new CA until the speaker's
certificate has moved and every controller has restarted.

Client certificates are unaffected: the client still presents
`client_cert_path` and `client_key_path` as before.

### Consequences

A speaker whose certificate chains to a public CA while `ca_cert_path` names a
different CA no longer connects, and the controller does not start. Such an
operator unsets `ca_cert_path` to trust the system store, or points it at the
issuing CA. A pre-1.0 break, with an upgrade note.

## Amendment: rustbgpd 0.88.0 minimum

**Status:** Accepted 2026-12-20. It changes the minimum daemon and the qualified
release; the rest of the decision stands.

### Context

The paged FlowSpec amendment kept the minimum at 0.83.0.
rustbgpd 0.88.0 fixes cases where a peer using Graceful Restart could keep a
blackhole after it was deleted. It also stops withdrawing one source's FlowSpec
rule from removing a rule another source still advertises when the two differ
only in an ignored bit. Finally, FlowSpec rules are no longer sent back to the
neighbor they came from.

### Decision

prefixd now requires rustbgpd 0.88.0, and startup refuses 0.87.0 and older. The
minimum brings the 0.86.0 paged FlowSpec read contract, the 0.87.0 TLS 1.3
groups, stricter injection validation and local-AS validation of injected
blackholes, and the 0.88.0 fixes above. Both local FlowSpec inventory readers
require a consistent page version and total count and reject stale rows.
Version 0.88.0 is the only qualified
release; the earlier 0.83.0, 0.86.0 and 0.87.0 lanes are removed.

### Consequences

An unversioned whole-table reply no longer counts as a complete inventory.
The upgrade guide gives the ordered
speaker upgrade; starting a newer controller against an older speaker runs
migrations before refusing the speaker.

## Amendment: ship rustbgpd 0.89.1, keep the 0.88.0 minimum

**Status:** Accepted 2026-12-22. It replaces "0.88.0 is the only qualified
release" above; the rest of the decision stands.

### Context

rustbgpd 0.89.1 fixes two cases where a removed injected route or FlowSpec rule
could stay at a client after a planned Graceful Restart. prefixd needs no new
RPC, field or behavior from it. There is no 0.89.0 container image.

### Decision

Compose and the CI labs pin 0.89.1. The minimum stays 0.88.0, because a
controller must not refuse a daemon that meets its contract. Both releases are
qualified, so both run the full fixture suite in CI. The vendored proto stays at
0.88.0: generated from the minimum, the stubs cannot offer a field that a
supported daemon lacks. prefixd has no version-dependent code.

### Consequences

CI runs one more speaker lane. A test checks that the fixture releases, the CI
matrix and the release policy list the same versions, and that Compose and the
CI labs pin the newest. A release that prefixd does need still raises the
minimum.

## Amendment: ship rustbgpd 0.90.0, keep the 0.88.0 minimum

**Status:** Accepted 2026-12-24. It replaces the shipped release named in the
0.89.1 amendment above; the rest of the decision stands, including the 0.88.0
minimum and the vendored 0.88.0 proto.

### Context

rustbgpd 0.90.0 fixes further cases where a removed injected rule or blackhole
stayed at a router, and it waits up to 30 seconds for Graceful Restart
neighbors that do not return before sending End-of-RIB after a planned restart.
prefixd needs no new RPC, field or behavior from it. No prefixd release shipped
0.89.1, so 0.89.1 leaves the qualified list.

### Decision

Compose and the CI labs pin 0.90.0. The minimum stays 0.88.0, because a
controller must not refuse a daemon that meets its contract. The qualified
releases are 0.88.0 and 0.90.0, so both run the full fixture suite in CI. The
vendored proto stays at 0.88.0, and prefixd has no version-dependent code. The
fields, the enum value and the RPC that 0.90.0 adds to `rustbgpd.proto` are
additive, and prefixd uses none of them.

### Consequences

CI keeps two speaker lanes, for 0.88.0 and 0.90.0. A test checks that the
fixture releases, the CI matrix and the release policy list the same versions,
and that Compose and the CI labs pin the newest. A release that prefixd does
need still raises the minimum.

## Amendment: ship rustbgpd 0.90.1, keep the 0.88.0 minimum

**Status:** Accepted 2026-12-25. It replaces the shipped release named in the
0.90.0 amendment above; the rest of the decision stands, including the 0.88.0
minimum and the vendored 0.88.0 proto.

### Context

rustbgpd 0.90.1 fixes remaining cases where a removed route or FlowSpec rule
could stay after a planned Graceful Restart for clients with both IPv4 and
IPv6 and very large tables, sends first tables in pages, and adds
`rbgp prepare-restart` for planned restarts. prefixd needs no new RPC, field
or behavior from it. 0.90.0 is replaced in Compose and CI but still accepted.

### Decision

Compose and the CI labs pin 0.90.1. The minimum stays 0.88.0, because a
controller must not refuse a daemon that meets its contract. The qualified
releases are 0.88.0 and 0.90.1, so both run the full fixture suite in CI. The
vendored proto stays at 0.88.0, and prefixd has no version-dependent code. The
fields, messages, enum value and RPCs that 0.90.0 and 0.90.1 add to
`rustbgpd.proto` are additive, and prefixd uses none of them.

### Consequences

CI keeps two speaker lanes, for 0.88.0 and 0.90.1. A test checks that the
fixture releases, the CI matrix and the release policy list the same versions,
and that Compose and the CI labs pin the newest. A release that prefixd does
need still raises the minimum.

## Amendment: ship rustbgpd 0.90.3, keep the 0.88.0 minimum

**Status:** Accepted 2026-12-26. It replaces the shipped release named in the
0.90.1 amendment above; the rest of that decision stands, including the 0.88.0
minimum and the vendored 0.88.0 proto.

rustbgpd 0.90.2 and 0.90.3 fix three more cases where a deleted blackhole, or in
one of them a deleted FlowSpec rule, could stay at a client after a planned
restart. `rustbgpd.proto` differs from 0.90.1 only in comments. Compose, the CI
labs and the second CI speaker lane move from 0.90.1 to 0.90.3, so 0.88.0 and
0.90.3 are the qualified releases. prefixd still accepts 0.90.0, 0.90.1 and
0.90.2.

## Amendment: ship rustbgpd 0.90.4, keep the 0.88.0 minimum

**Status:** Accepted 2026-12-26. It replaces the shipped release named in the
0.90.3 amendment above; the rest of that decision stands, including the 0.88.0
minimum and the vendored 0.88.0 proto.

rustbgpd 0.90.4 fixes a case where a slow-reading client receiving its first
table in pages could keep a withdrawn FlowSpec rule while other routes kept
changing. Compose and the CI labs move from 0.90.3 to 0.90.4 (the last
qualified entry), while CI runs three speaker lanes so 0.88.0, 0.90.3 and
0.90.4 are all qualified releases. 0.90.3 stays qualified because `prefixdctl
update apply` in 0.33.0 replaces only the controller and dashboard and leaves
rustbgpd 0.90.3 running until the speaker is moved in a quiet window; most
upgraded installs run the new controller against 0.90.3, so that pair is
tested rather than merely accepted. prefixd still accepts 0.90.0, 0.90.1 and
0.90.2.

The stubs keep following 0.88.0; two unused fields have new names in the 0.90.4
file, with the same numbers, so nothing changes on the wire.
