# ADR 041: Check FlowSpec bring-up with `prefixdctl doctor`

## Status

Proposed 2026-12-21. Read-only first. No canary is authorized by this decision.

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

Return `200` for a completed report, including on standby. Bound the request
including auth to five seconds. Run independent reads concurrently, at most
three seconds each (two for daemon health). No lifecycle lock, reconciliation,
lease renewal or routing write. Reuse the [health observations](../../src/api/handlers/health.rs),
not HTTP loopback. These are timestamped observations, not an atomic snapshot.

## Evidence and verdicts

`fail` means a negative finding or a failed supported read. `unobserved` means
no usable evidence. On timeout, stale peer rows, decode error or partial walk,
fail the read and mark dependent facts unobserved. Never synthesize zero rows.

| Check and source | Pass | Fail | Unobserved |
|---|---|---|---|
| Controller, both backends: [fence](../../src/fence.rs) `epoch` / `ensure_epoch`, readiness, verified binding and health DB read | Active throughout, bound, not draining, DB readable | Standby, lost tenure even if regained, draining, wrong target or DB error | Tenure-dependent evidence invalidated by a fence change |
| Injection lease: [LeaseHealth](../../src/domain/lease.rs), rustbgpd only | Live generation, time remaining, renewal neither overdue nor stopped | Renewal failing, expired, overdue, stopped or known leased intent with no generation | No generation yet, disabled, dry-run not renewing, standby uncertainty, or GoBGP unsupported |
| Speaker reachability: rustbgpd `GetHealth`; GoBGP `ListPeer` | Healthy daemon; complete GoBGP stream even if empty | Unhealthy or failed RPC | Observer absent |
| Daemon version | rustbgpd meets the startup parser and `MINIMUM_DAEMON_VERSION` (0.88.0, [ADR 023](023-rustbgpd-over-grpc.md)) | Older or unreadable reported version | Probe failed; GoBGP has no daemon observer or runtime minimum check. A fixture pin is not a probe |
| Session roster and each enabled peer: rustbgpd `ListNeighbors`, GoBGP `ListPeer` | At least one enabled peer; each passes [`PeerStatus::is_up`](../../src/bgp/announcer.rs) | Complete empty or all-disabled roster, down, latched, unknown admin state or unbound interface | Disabled peer (identify separately), missing observer or failed roster for individual states |
| Negotiation per intended FlowSpec peer | Established and expected families present | Authoritative set lacks a required family | Down, unavailable negotiation or unsupported adapter |
| [Local FlowSpec read](../../src/api/handlers/speaker.rs) | Complete, including empty; pass means readable only | Failed or incomplete | No reader |
| Export per eligible FlowSpec rule and peer | Fresh `committed` | `withheld` (show reason), `not_established`, `no_local_route`, no established peers or read failure | `pending`, historical, no eligible rule, missing session evidence or unsupported |

Standby may read peers and inventory. Discard current export claims on fence
loss, even after regain. The fence covers one database, not other writers.
Lease health is a local estimate. Show `leased_flowspec` separately: a
blackhole lease alone does not protect FlowSpec.

**Families.** Neither adapter returns them in `PeerStatus` today. Extend the
[rustbgpd decoder](../../src/bgp/rustbgpd.rs) in slice 1: the [existing wire API](../../proto/rustbgpd.proto)
has `NeighborState.negotiation_available` and `negotiated_session.families`.
Require a fresh Established row, explicit availability and present payload.
Compare against configured FlowSpec families per peer, not every family on every
session. Show global IPv4/IPv6 (AFI 1/2, SAFI 133) and VPN (134) separately.
Fail a deployment with no enabled FlowSpec peer or no negotiated path for a
configured VPN family when coverage is complete. Local `speaker.vpn_families`
is adapter support, not negotiation. GoBGP cannot serve VPN scopes here.

**RIB and export.** [rustbgpd](../../src/bgp/rustbgpd.rs) reads retained local
injections, including nonselected rules. Use the reconciler's [export snapshot](../../src/domain/export_evidence.rs)
for active unexpired rules of this POP, excluding dry-run origins. Do not poll
per route. `ListFlowSpecExportDispositions` uses the exact match,
family and RD; `committed` means post-policy Adj-RIB-Out, not receipt. Keep
`export_policy` and `family_not_negotiated` distinct. Reject historical rows,
failed refreshes, changed sessions and evidence older than two reconciliation
intervals. Keep the original observation time. The wire also offers selected
Loc-RIB and `advertised_peer_address` views; the current reader uses neither.

[GoBGP](../../src/bgp/gobgp.rs) reads local paths in both GLOBAL tables after
import policy, not retained intent. No export observer. The [GoBGP protocol](../../proto/gobgp.proto)
has local/remote capabilities, AFI/SAFI counters and `ListPath` ADJ_OUT; none
is decoded as negotiated families or exact committed export today. Qualify
those semantics before adding observers. Require new daemon evidence where the
existing API cannot establish them. Never infer export from advertised counts.

## Output and exit

Print POP, backend, mode and time, then `STATE CHECK SUBJECT REASON` rows,
for example `fail family 192.0.2.1 ipv4_flowspec_missing`. Sort by check,
scoped peer identity, family and mitigation ID. `doctor --json` and the existing
`--format json` emit the same report on stdout:

```text
{schema_version: 1, pop: string, backend: string, mode: string,
 checked_at: RFC3339, leased_flowspec: boolean, result: pass|fail|unobserved, checks: [
 {check: string, state: pass|fail|unobserved, reason: stable_code,
  observed_at: RFC3339|null, peer?: string, family?: string,
  mitigation_id?: UUID, version?: string, minimum?: string, count?: integer}]}
```

Allowlist fields and reason codes. Omit unavailable counts. Never emit raw
errors, URLs, keys, peer descriptions or policy text in reports, stderr or logs.
Fail outranks unobserved; only a complete all-pass report exits 0. Either other
result exits 1 with a stderr summary, deliberately including idle deployments
without export evidence and unsupported GoBGP observations. No empty success.
Keep [CLI exits](../reference/cli.md#exit-codes): usage 2, transport or required
body read 3, 401/403 → 4, 404 → 5, 400/422 → 6, other failures including invalid
JSON → 1. Never retry a missing endpoint with weaker checks.

## Consequences and rollout

1. **Read-only.** Test a fresh Established peer missing FlowSpec, a failed
   speaker RPC and an unsupported observer: respectively fail negotiation,
   fail the read without empty peers, and report unobserved, never pass.
   Exercise both backends, empty and truncated inventories, a fence loss and
   regain, stale exports, auth and POP refusal, secret canaries, both formats
   and exits. Assert zero speaker mutations, including on cancellation.
2. **Qualify additional observations.** Against released daemons vary one
   peer's negotiated family and deny one exact rule by export policy. Require
   agreement with the daemon's per-peer view. A sibling route with the same
   destination or a nonzero counter must not turn denial into a pass. Leave
   unsupported checks unobserved. A new rustbgpd RPC contract raises the minimum.
3. **Defer `--canary <prefix>` pending a separate safety decision.** A controller
   TTL requires a running controller. The [shared lease](003-fail-open-ttl.md)
   can outlive one rule; GoBGP has no lease. Require speaker-enforced per-rule
   absolute expiry within 60 seconds of admission, including delayed adds
   and replay. Test controller death and, separately, continued renewal of a
   sibling rule. Neither may extend the canary. No ordinary TTL fallback.

A future explicit POST requires an attributable Admin, enforced mode and a
fresh fenced turn. Reject anonymous, dry-run and standby requests. Admit one
operator-reserved, allowlisted global `/32` or `/128` discard only. Under the
lifecycle lock, validate the entire inventory and reject customer or asset
overlap, safelists, existing or pending rules and unknown ownership. Never
adopt or extend a rule. Reuse [manual admission](../../src/api/handlers/manual_flowspec.rs),
quota, rate limits, target checks and audit. Refuse any TTL policy or extension
that could exceed the cap. Preview is not authorization.

Persist the run ID, authenticated actor, reason, mitigation ID, deadline and
cleanup obligation atomically before announcing. The controller, not the CLI,
owns recovery. Check the exact match, discard action and provenance. Require
confirmed add and fresh accepted local state (qualify rustbgpd's selected
local path separately from retained intent), then committed export to intended
peers where observable. Report missing proof as unobserved. On success,
check failure, timeout or disconnect, drive
[durable withdrawal](../../src/domain/withdrawal.rs) immediately; restart resumes
unfinished runs. Persist the frozen rule, target and original withdrawal
operation ID before delete. Never reannounce an ambiguous delete. Require
terminal row and matching completion audit, then fresh exact absence for local
removal proof. An unknown commit requires a fresh lookup by run ID, not a
second add. Pending or unknown cleanup exits 1 even if all checks passed.
Never claim cleanup from TTL alone. Kill the CLI after admission, fail the evidence read
and lose the delete reply: prove one operation survives and cleanup converges.

**Router checks stay manual.** On Juniper MX inspect hidden routes and RFC 9117
validation. On Cisco IOS XR check `local-install` and programmed filters. On
both verify receipt, route-target import and VRF resolution, then use traffic
and counters to test enforcement. A passing report proves none of these.

## Open questions

- Should operators supply an expected peer/family list to detect a peer missing
  from speaker configuration entirely?
- Is a hard-expiring canary worth a new speaker contract, or should it stay out?
