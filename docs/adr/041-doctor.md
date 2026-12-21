# ADR 041: Check FlowSpec bring-up with `prefixdctl doctor`

## Status

Accepted 2026-12-21. Read-only first. No canary is authorized by this decision.

## Context

An Established peer can lack FlowSpec. A speaker can retain a rule but withhold
it from that peer. Check each stage separately before the first attack.

## Decision

Add `GET /v1/doctor`. The CLI renders one controller report. Composing
`/v1/ready`, `/v1/health/detail`, `/v1/speaker/routes` and mitigation detail
could mix fence tenures and download whole inventories. [`cmd_peers`](../../src/bin/prefixdctl.rs)
only gets session states from health. Keep credentials and [speaker access](025-pluggable-speaker-backends.md)
on the controller.

Use `AuthPrincipal` and `require_auth` as for health detail (Viewer or higher).
Deny ingest tokens and wrong-POP credentials before probing. Apply the existing
[auth modes](../../src/api/auth.rs), including anonymous Admin in `none`;
never expose this as public readiness. Diagnose only the running POP and its
registered target. No caller-supplied endpoint, cross-POP query or fan-out.

Authentication is read-only too. Do not stamp a token's `last_used_at`,
extend a session, save or delete a session, or set a cookie. Reject stale
session credentials without flushing the stored session. Ordinary requests
still apply their normal session invalidation rules.

Return `200` for a completed report, including on standby. Bound the request
including auth to five seconds; auth that exhausts the bound returns `503` and
no report. Run independent reads concurrently, each bounded by min(3 s, time
remaining), or min(2 s, time remaining) for daemon health. A read that
exhausts its own 3 s (or 2 s) bound fails. A read cut short because the
five-second request bound fired is `unobserved` (`deadline_exceeded`), with its
dependent facts; the response is still the complete report, never an empty
report or a pass. No
lifecycle lock, reconciliation, lease renewal or routing write. Reuse the
[health observations](../../src/api/handlers/health.rs), not HTTP loopback.
These are timestamped observations, not an atomic snapshot.

## Evidence and verdicts

`fail` means a negative finding or a failed supported read. `unobserved` means
no usable evidence. On a read's own timeout, stale peer rows, decode error or
partial walk, fail the read and mark dependent facts unobserved; a read cut by
the request bound is `unobserved` as above. Never synthesize zero rows.

**Peer scope.** An *intended FlowSpec peer* for a family is an enabled peer
whose speaker-configured families (`NeighborConfig.families`) include that
family. Negotiation and export rows cover intended FlowSpec peers only. An
enabled unicast-only peer, such as an RTBH-only router, is out of scope for
both and never yields `withheld family_not_negotiated`. An admin-disabled peer
is listed once as `unobserved` (`admin_disabled`) and is out of scope for both
rows; it never fails them.

| Check and source | Pass | Fail | Unobserved |
|---|---|---|---|
| Controller, both backends: [fence](../../src/fence.rs) `epoch` / `ensure_epoch`, readiness, verified binding and health DB read | Active throughout, bound, not draining, DB readable | Standby, lost tenure even if regained, draining, wrong target or DB error | Tenure-dependent evidence invalidated by a fence change |
| Injection lease: [LeaseHealth](../../src/domain/lease.rs), rustbgpd only | Live generation, time remaining, renewal neither overdue nor stopped | Renewal failing, expired, overdue, stopped or known leased intent with no generation | No generation yet, disabled, dry-run not renewing, standby uncertainty, or GoBGP unsupported |
| Speaker reachability: rustbgpd `GetHealth`; GoBGP `ListPeer` | Healthy daemon; complete GoBGP stream even if empty | Unhealthy or failed RPC | Observer absent |
| Daemon version | rustbgpd meets the startup parser and `MINIMUM_DAEMON_VERSION` (0.88.0, [ADR 023](023-rustbgpd-over-grpc.md)) | Older or unparsable reported version | Probe failed; GoBGP has no daemon observer or runtime minimum check. A fixture pin is not a probe |
| Session roster and each enabled peer: rustbgpd `ListNeighbors`, GoBGP `ListPeer` | At least one enabled peer; each passes [`PeerStatus::is_up`](../../src/bgp/announcer.rs) | Complete empty or all-disabled roster, down, latched, unknown admin state or unbound interface | Admin-disabled peer, missing observer or failed roster for individual states |
| Negotiation per intended FlowSpec peer and family | Established and the family negotiated | Authoritative set lacks the family | Down, scope unread, unavailable negotiation or unsupported adapter |
| [Local FlowSpec read](../../src/api/handlers/speaker.rs) | Complete, including empty; pass means readable only | Failed or incomplete | No reader |
| Export per eligible FlowSpec rule and intended peer | Fresh `committed` | `withheld` (show reason), `not_established`, `no_local_route`, no established intended peer or read failure | `pending`, historical, stale, cut off by the pass budget (`export_budget_exhausted`), no eligible rule, scope unread, missing session evidence or unsupported |

Standby may read peers and inventory. Discard current export claims on fence
loss, even after regain. The fence covers one database, not other writers.
Lease health is a local estimate. Show `leased_flowspec` separately: a
blackhole lease alone does not protect FlowSpec.

**Families.** Neither adapter returns them in `PeerStatus` today. Extend the
[rustbgpd decoder](../../src/bgp/rustbgpd.rs) in slice 1. On rustbgpd 0.88.0
the existing `ListNeighbors` walk already carries both sides in the
[wire API](../../proto/rustbgpd.proto): `NeighborState.config.families` for
scope, and `negotiation_available` with `negotiated_session.families` for
negotiation. Qualify that the reported configuration is effective, including
peer-group inheritance and the empty-list `ipv4_unicast` default; until it is,
scope is unobserved. For negotiation require a fresh Established row, explicit
availability and present payload. Show global IPv4/IPv6 (AFI 1/2, SAFI 133) and
VPN (134) separately. Match scope by rustbgpd's canonical family labels, not by
AFI/SAFI: `ipv4_flowspec` and `ipv6_flowspec`, and for VPN
`l3vpn_ipv4_flowspec` and `l3vpn_ipv6_flowspec` (rustbgpd 0.88.0). Fail a deployment with no intended FlowSpec peer, or no
negotiated path for a configured VPN family, when scope is complete.
`speaker.vpn_families` is a health-detail field derived from config
`bgp.vpn_scopes`; it describes adapter registration, not negotiation. GoBGP
cannot serve VPN scopes here. GoBGP `ListPeer` carries `afi_safis[].config`,
which prefixd does not decode; GoBGP scope stays unobserved until that is read
and qualified.

**RIB and export.** [rustbgpd](../../src/bgp/rustbgpd.rs) reads retained local
injections, including nonselected rules. Use the reconciler's [export snapshot](../../src/domain/export_evidence.rs)
for active unexpired rules of this POP, excluding dry-run origins. Do not poll
per route. `ListFlowSpecExportDispositions` uses the exact match,
family and RD; `committed` means post-policy Adj-RIB-Out, not receipt. Keep
`export_policy` and `family_not_negotiated` distinct. Reject historical rows,
failed refreshes, changed sessions and evidence older than two reconciliation
intervals. Keep the original observation time. The wire also offers selected
Loc-RIB and `advertised_peer_address` views; the current reader uses neither.

The [reconciler](../../src/scheduler/reconcile.rs) reads exports under a
10-second pass budget and rotates its start cursor. A rule the pass does not
reach is stored as an error row. Carry that cause as a structured field, not
error text, and report it `unobserved` (`export_budget_exhausted`), not `fail`.
On large tables rotation can also leave rows older than two intervals, which
are `unobserved` as stale.

[GoBGP](../../src/bgp/gobgp.rs) reads local paths in both GLOBAL tables after
import policy, not retained intent. No export observer. The [GoBGP protocol](../../proto/gobgp.proto)
has local/remote capabilities, AFI/SAFI counters and `ListPath` ADJ_OUT; none
is decoded as negotiated families or exact committed export today. Qualify
those semantics before adding observers. Require new daemon evidence where the
existing API cannot establish them. Never infer export from advertised counts.

**Speaker-side complements.** rustbgpd's `NeighborConfig.required_families`
refuses a session whose negotiated intersection lacks a listed family;
deployment docs should recommend it for FlowSpec peers. `rbgp doctor` triages
the daemon itself. Both complement this report, which adds prefixd's fence,
lease, rule and export view; neither replaces it.

## Output and exit

Print POP, backend, mode and time, then `STATE CHECK SUBJECT REASON` rows,
for example `fail family 192.0.2.1 ipv4_flowspec_missing`. Sort by check,
scoped peer identity, family and mitigation ID. The existing global
`-f/--format json` emits the report on stdout; doctor adds no `--json` flag:

```text
{schema_version: 1, pop: string, backend: string, mode: string,
 checked_at: RFC3339, leased_flowspec: boolean, result: pass|fail|unobserved, checks: [
 {check: string, state: pass|fail|unobserved, reason: stable_code,
  observed_at: RFC3339|null, peer?: string, family?: string,
  mitigation_id?: UUID, version?: string, minimum?: string, count?: integer}]}
```

`version` is the parsed daemon version (`major.minor.patch`), never the raw
reported string. Allowlist fields and reason codes. Omit unavailable counts.
Never emit raw errors, URLs, keys, peer descriptions or policy text in reports,
stderr or logs.

Doctor is an explicit exception to "exit codes describe request success, not
health", like the `mitigations withdraw` `202` and `safelist add` code 9. A
received report exits 0 only when complete and all-pass, 10 when any check
fails, and 11 when none fails but at least one is unobserved. Fail outranks
unobserved. Codes 10 and 11 exit with a stderr summary, deliberately including
idle deployments without export evidence and unsupported GoBGP observations.
No empty success. The existing [CLI exits](../reference/cli.md#exit-codes) keep
their meaning for requests that do not yield a report: usage 2, transport or
required body read 3, 401/403 → 4, 404 → 5, 400/422 → 6, other failures
including `500`, `503` and invalid JSON → 1. The CLI sets its own request
deadline above the server bound; expiry is a transport timeout and exits 3.
Never retry a missing endpoint with weaker checks. The implementation slice
adds codes 10 and 11 and the doctor exception to the CLI reference.

**Expected peers.** The report carries one `scope` row per peer and family
(peer, family and state). `--expect-peer <addr>=<family>`, repeatable, is
compared by the CLI against those rows. It adds no persisted configuration;
the server stays roster-based. An expected peer missing from the report, or not
an intended FlowSpec peer for that family, fails; one whose scope is unread is
unobserved. Expected-peer results count toward exit codes 10 and 11.

### Amendment: peer administrative state (2026-12-21)

Add `admin_state?: string` to `peer` checks in schema version 1. Use the
[health detail values](../reference/api.md#health-detail-authenticated) from
the same speaker field, separate from the check verdict. An operator disable
and a configuration disable both keep reason `admin_disabled`. A latch or an
unknown administrative state still fails the session check. Do not add this
field to scope, family, export or client-side expectation rows. No peer row
is invented when the roster is unavailable. Expectations and exit codes do
not change.

## Consequences and rollout

1. **Read-only.** Test a fresh Established peer missing FlowSpec, a failed
   speaker RPC and an unsupported observer: respectively fail negotiation,
   fail the read without empty peers, and report unobserved, never pass.
   Exercise both backends, an enabled unicast-only peer and a disabled peer
   (neither fails negotiation or export), empty and truncated inventories, a
   budget cut-off, a fence loss and regain, stale exports, the five-second
   bound, auth and POP refusal, secret canaries, both formats and exits 0, 10
   and 11. Assert zero speaker mutations, including on cancellation.
2. **Qualify additional observations.** Against released daemons vary one
   peer's negotiated family and deny one exact rule by export policy. Require
   agreement with the daemon's per-peer view. A sibling route with the same
   destination or a nonzero counter must not turn denial into a pass. Leave
   unsupported checks unobserved. A new rustbgpd RPC contract raises the minimum.
3. **Defer `--canary <prefix>`.** No new speaker contract for now. A controller
   TTL requires a running controller, and the [shared lease](003-fail-open-ttl.md)
   can outlive one rule. The candidate is a dedicated, never-renewed rustbgpd
   lease owner per canary run (owner-scoped leases in the wire API), which
   gives speaker-enforced expiry without a new contract. Its limits: the
   deadline runs from when the last leased add lands; each retried add
   extends the deadline to now plus one lease; it does not cover a daemon restart; at most 64 live
   owners exist; and reconciliation must recognize the owner and never adopt
   it. The canary stays deferred until that owner is qualified. No canary is
   ever offered on GoBGP, which has no lease.

A future canary ADR must meet these constraints: an attributable Admin in
enforced mode on a fresh fenced turn, never anonymous, dry-run or standby; one
operator-reserved, allowlisted global `/32` or `/128` discard, admitted through
[manual admission](../../src/api/handlers/manual_flowspec.rs) under the
lifecycle lock with no overlap, safelist hit, existing rule or ownership doubt;
the run persisted with actor, reason and deadline before announcing; controller-owned
cleanup through [durable withdrawal](../../src/domain/withdrawal.rs) that
resumes after restart and never reannounces an ambiguous delete; and proof of
local removal before cleanup is reported, never TTL alone.

**Router checks stay manual.** On Juniper MX inspect hidden routes and RFC 9117
validation. On Cisco IOS XR check `local-install` and programmed filters. On
both verify receipt, route-target import and VRF resolution, then use traffic
and counters to test enforcement. A passing report proves none of these.
