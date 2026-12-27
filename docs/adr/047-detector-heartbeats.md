# ADR 047: Know when a detector goes silent

**2026-12-23. Receiver, authenticated health detail, [Community sender](../how-to/detectors/fastnetmon.md#community-heartbeats), [Watchdog recipe](../how-to/detectors/alertmanager.md) and [incidents](../how-to/alerting.md#when-a-detector-goes-silent) implemented.**

A quiet link, a stopped detector, a revoked token and a blocked callback can
all leave the same empty event list. A running collector can stop receiving
flows. Ask separately when the source checked in and when it last saw traffic.

## Decision

Opt in per `(POP, source)` in `correlation.yaml`. Under `sources.fastnetmon`,
for example, set `heartbeat_interval_seconds: 90`. Ship no watches enabled.
Monitoring works with correlation off. Send every 30 seconds; set the
maximum gap to 60–86400 seconds. Set `heartbeat_traffic: true` only for feeds
expected to advance within the same interval. This setting defaults to off
and requires an interval. A quiet feed looks like lost input.

After a restart or takeover, an open incident records stale traffic but not
which source owed progress. A beat without an age could come from Watchdog
or from a broken counter reader. Requiring progress from both would prevent
recovery. Counting either beat as progress could clear a real fault.

One silent source warrants the usual operations warning, including to opted-in
pagers. Another live source never suppresses it: matching customers, weights
or reports cannot prove both watch the same links, families and vectors.
A beat proves neither coverage nor a working ban script. Silence alone
does not prove lost protection. Neither warrants a route change.

Only explicit beats count. Normal, outgoing, refused or replayed reports and
authentication alone never count: a human or retry can send an event without
a working check. Keep event `last_seen` separate. Automation pause leaves
monitoring on. Beats never gate or change mitigation, [open attacks](045-open-attacks.md),
correlation, leases or readiness. No ban waits for a beat or takes its lock.

## Request and cost

`POST /v1/detectors/heartbeat` with `Authorization: Bearer <ingest token>` and
`application/json` over TLS outside the isolated kit. `{"traffic_age_seconds":12}`
gives nonnegative whole seconds since progress on the sender's monotonic clock.
`{}` counts for liveness alone on any watch. With `heartbeat_traffic: true`,
send `{"traffic_age_seconds":null}` until the first increase, then send the
age. Without traffic monitoring, reject the field even if null (`400`).
Reject duplicate and unknown fields, including source, POP and timestamps.
A replay counts again: under TLS a sender able to replay the request already
has the token. No clock comparison or replay window. Never queue old beats.

Extend [ADR 034](034-source-bound-api-tokens.md) in `credentials` only. Use the
ordinary token check including expiry, revocation and POP. Credit only the bound
source at the receiving POP. An unbound POP grant works across sites; bind per
site to prevent that. Tokens sharing a source, including during rotation, can
mask each other. Use distinct grants **and source names** for independent checks.
No Admin, session, other scope or adapter signature qualifies. Reject watches in
`none` and `mtls`: both supply operators, not detector identities. The removed
`bearer` auth mode stays invalid.

Return `204` on acceptance. Use [standard errors](040-api-error-codes.md): `400`
invalid body, `401` missing or invalid token, `403` wrong mode, scope, POP or
unwatched source, `413` over 1 KiB, `415` wrong media type, `429` rate limit,
`503` standby or unavailable token store. Register OpenAPI and route tests.
Never log the body or token. No lifecycle lock, per-beat audit or storage.

[Authentication](../../src/api/auth.rs) makes one indexed token lookup in a
[bounded transaction](../../src/db/repository.rs) (begin, timeout setup, select,
rollback and release). `last_used_at` adds a best-effort write transaction on
a spare connection, one in flight per token. Failed or skipped writes can retry
next request. At one token per source, beats every 30 s and stamps every 60 s:

| Sources | Lookups/min | Average lookups/s | Stamp updates/min at most |
| --- | --- | --- | --- |
| 3 | 6 | 0.10 | 3 |
| 50 | 100 | 1.67 | 50 |

Accept at most one beat/s per source. Alone that allows 3 or 50/s and cannot
bound lookups: identity comes after SQL. Before authentication use one bucket
for the route per controller (5/s, burst 50), shared across clients and
separate from reports and other writes. Stagger senders. Bursts still
can delay auth in the shared ten-connection pool. Credential reads have nine
permits and yield the last slot. No new pool, worker or batching. A flood
without valid tokens can use up the pre-auth bucket: real beats then get `429`
and the source is reported silent. That warning is right, since its beats do not
arrive, and bans keep their own limit.

## What the controller remembers

Receiver clarification: after the common request limits and active check,
reject non-credentials modes before reading credentials. Check the token
and watch before reading the body, then charge the source only on acceptance.
While token reads are blind, refuse beats until the next successful probe.
Enabling traffic on an existing watch starts a separate grace period without
discarding liveness. A request crossing retirement or a traffic-mode change
must retry; a limit-only change keeps the same watch.

Keep only local monotonic watch start, last accepted receipt and traffic age
per watched source. At each check add elapsed time since receipt to reported
age. Until first progress, count from watch start, not each null. Once a source
reports traffic, missing data cannot renew it: age the previous evidence.
While silent, report silence, not a new traffic fault. Neither silence nor a
liveness-only beat clears an existing traffic fault.

Start the clock on becoming active or enabling a watch, even if no beat
ever arrives. Show fresh evidence at once, but allow a full interval before
opening either fault. At the limit a gap is overdue. Changing the interval
keeps the evidence and applies the new limit. If the change comes while a beat
or progress is overdue, only a newer one ends that fault: a longer interval
alone is no recovery. For maintenance remove the interval, and `heartbeat_traffic` with it, or the whole source, and reload.
Restoring the watch starts over. Turning off traffic monitoring retires only
the traffic check.

Standby returns `503`. Fence loss discards samples; reject late results from
the old [tenure](042-controller-fence.md) or a retired watch. While token
checks are unavailable, return `503`, reset all watches to waiting and try one
bounded token lookup per five-second check. A beat's lookup that takes longer
than one second is unavailable too, even if the sender has disconnected, and
the probe has the same limit. Restart the interval when the store answers, even
if no detector returns. Rejection of a revoked token is an answer, not an
outage. Wall-clock jumps do not age receipts.

A restart can delay detection by a full interval plus one check. More frequent
restarts can hide silence. Show uptime, waiting since reset and last beat
**since this controller started** in authenticated health detail, `prefixdctl status`,
[doctor](041-doctor.md) and Detectors. Show source, limit and ages; after reset
show “no beat yet”, never prior history. Doctor fails overdue checks (10);
waiting is unobserved (11 unless a failure wins). Count watches by fixed state
only: `prefixd_detector_watches{state}` and `prefixd_detector_traffic{state}`.

Doctor samples watches after the other reads, against the ownership at
request start. A handoff makes that sample unknown. The report carries one
`detector_heartbeat` check per watch; silence takes precedence over traffic.
An older controller without the list has no evidence, unlike an explicit
empty list. The CLI treats that missing observation as unobserved. Scrapes
use the same age calculation under the existing fence read and publish
only active counts, including zeros for states with no sources.

## Incidents

Extend the [existing evaluator](../../src/scheduler/operations.rs) and cause text.
Migration 038 adds `detector_silent` and `detector_traffic_stale` to the
[031 constraint](../../migrations/031_operations_incidents.sql) in a new file.
Every five seconds after first reconciliation, any overdue watch confirms its
cause. Unknown or waiting neither opens nor clears. Dry-run only displays state.
The five seconds cover sampling, not database delays or alert delivery.

Adopt the open POP incident on restart or takeover. Only the incident and
cause codes survive, not receipts, affected source names or recovery timers.
Keep watch settings identical across controllers. After a reset require fresh
evidence or explicit retirement from all watches for silence and all traffic
watches for stale traffic. Otherwise check only affected sources. Clear each
cause after continuous health for 60 seconds or two reconciliation intervals,
whichever is longer. A late beat or a blind period breaks the hold even
between checks. A gap between two checks of a source that did not fail in this
incident does not restart it.

Keep [post-commit alerts](../how-to/alerting.md#send-operational-incidents):
`operations.degraded` on open or cause change, `operations.recovered` on final
clearance. One incident per POP. Name up to three affected sources and count
the rest: “pop-a: fastnetmon missed its 90 s heartbeat; check process, path and
token” or “Heartbeat received; no counter progress for 90 s.”

Incident clarification: a removed check retires its source, and the cause
clears after the hold. That proves nothing about the detector, so
`operations.recovered` then says that its recovery is not confirmed. The alert
takes sources and limits from the check that made the change; other members or
ages of the same cause send nothing. An adopted cause names no source, and its
recovery says that the failed detector is not known. While the source is
unknown, any check removed during the fault counts as retired. Health reports
`detector_waiting` if waiting watches are all that is missing, and
`not_confirmed` while token checks are unavailable.

## Alternatives

- Last-event alerts page on quiet days. Prometheus process checks alone miss a revoked grant.
- Polling detectors needs credentials and tests the opposite direction.
- Durable clocks could preserve exact history across restarts. Checkpoints, writer
  handoff and batching cost more than one fresh interval at this scale.

## Implementation and pass bars

Land after the switch to jiff and open attacks step 2 (migration 037).

1. **Config and endpoint.** Validate startup, check, reload and editor round trips.
   Test all modes, scopes, POPs, rotation, limits and 3/50-source costs. No lost
   ban quota, lifecycle lock or secret leakage. No interval means no alert.
2. **Displays.** Test never connected, mixed traffic and liveness watches,
   doctor exits and bounded metrics. No incident writes yet.
3. **Incidents (038).** Stop one of two sources, revoke its token or block
   its path: same single incident by interval plus one check. Restart, failover,
   pause, clock jumps and store loss cause no false open or recovery. Test
   retirement, concurrent causes and takeover with a stale traffic cause.
4. **FastNetMon.** Enable `heartbeat_traffic` for the monitored feed.
   Independently of ban scripts, run a 30 s systemd timer checking
   the [FastNetMon service](https://fastnetmon.com/wp-content/uploads/2023/07/fastnetmon_community_book_20_jul_2023.pdf)
   and loopback [metrics](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L3312-L3350).
   Track increases in [`fastnetmon_netflow_ipfix_all_protocols_total_flows`](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/netflow_plugin/netflow_collector.cpp#L156-L157) or
   [`fastnetmon_sflow_flow_samples`](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/sflow_plugin/sflow_collector.cpp#L113); baseline on reset. A stopped process sends
   nothing. With no progress send the increasing age or null, never zero on
   reset. Bound POST to 2 s; on failure do nothing until next tick. Enable
   loopback metrics and a companion for the [dry-run kit](../tutorials/fastnetmon-starter.md).
   Repeat with that service and an isolated enforced controller: stopping opens
   one incident by interval + 5 s; starting with flows clears after the hold.
   Stop flows alone: report stale traffic while beats continue.
5. **Alertmanager.** Leave traffic monitoring off. Route only firing
   [Watchdog](https://github.com/prometheus-operator/kube-prometheus/blob/main/manifests/kubePrometheus-prometheusRule.yaml)
   to a [dedicated webhook](https://prometheus.io/docs/alerting/latest/configuration/#webhook_config)
   with fixed `{}` payload, bearer file, `send_resolved: false`, group interval
   15 s and [repeat 30 s](https://prometheus.io/docs/alerting/latest/configuration/#route).
   Verify repeats and silence on Alertmanager 0.35.1, never attack ingestion.

Compare live rules, deadlines, speaker calls and readiness with monitoring off
throughout, including normal TTL expiry. Any difference fails.

## Amendment 2026-12-24: Separate pages for controller and detector incidents

A POP previously held one open operations incident, so a silent detector could
keep the single PagerDuty or Opsgenie page open for days while a later
controller failure only updated that open page with no new alert and the old
summary.

### Decision: one open incident per class (Option B)

Split `operations_incidents` into two independent classes per POP, stored as
`kind` (`controller` or `detector`), with at most one open row per `(pop, kind)`:

| Class (`kind`) | Causes |
| --- | --- |
| `controller` | `withdrawal_pending`, `speaker_observation`, `reconciliation_failing` |
| `detector` | `detector_silent`, `detector_traffic_stale` |

No per-cause pages and no new configuration switches: `operations: true` stays
the sole opt-in.

Option A (one durable row with a second provider key suffix for detectors)
loses: (1) a detector-only incident already open before the upgrade holds bare
`incident_id` at PagerDuty and Opsgenie, so a post-upgrade controller failure
reusing bare `incident_id` deduplicates into the detector page instead of
paging again, while resolving a suffixed detector key leaves bare `incident_id`
open unless legacy-key state is persisted; (2) sharing one row mixes
`opened_at`, leaks `DetectorNews` across separate detector faults while a
controller cause stays open, forces synthetic provider-only resolves on an open
row and couples both classes on one optimistic write guard.

### Lifecycle, holds and failure modes

- **Open, update and resolve:** Each class runs the evaluator state machine
  independently against its `(pop, kind)` row. The first confirmed cause opens
  the row and sends `operations.degraded` with that row's `incident_id`, which
  remains the PagerDuty `dedup_key` and Opsgenie `alias`. Causes joining or
  clearing within the same class update the row and send `operations.degraded`
  with the same `incident_id` (deduplicated at pagers; delivered to chat and
  webhooks). Clearing the last cause resolves only that row and sends
  `operations.recovered` for that `incident_id`, closing only that class's
  page. `DetectorNews` attaches only to `detector` alerts.
- **Recovery hold:** Unchanged per cause inside each class (`max(2 *
  reconciliation_interval_seconds, 60)` s). Neither class's failures, flaps or
  blind periods reset the other class's recovery timers.
- **Restart, takeover, lost write answer and standby:** Standby never evaluates,
  writes or alerts. On fence acquisition the evaluator reads all open rows for
  the POP in one query (at most two) and adopts each into its class slot
  without alerting; `is_source_unknown` and `failed = None` apply only to the
  `detector` slot. A lost write reply or stale optimistic check resets reread
  and staged recovery timers for that class only; the next step adopts the
  committed row without re-sending (delivery stays at most once). A non-fence
  write failure on one class does not block observing the other and withholds
  `incidents_evaluated_at`.
- **Alert storms:** Existing confirmation thresholds (30 s after 120 s backlog
  age, >= 2 speaker failures or >= 3 reconciliation failures over 60 s, >= 60 s
  minimum heartbeat interval) and >= 60 s recovery holds bound both classes
  flapping together to at most twice the single-incident rate (one open and
  resolve per ~120 s per class). Extra silent sources joining an open detector
  cause still send nothing, classes never cross-trigger, and per-destination
  in-flight caps and per-`incident_id` trigger/resolve ordering stay intact.

### Migration, upgrade, downgrade and surfaces

- **Migration 041 (`migrations/041_operations_incident_kind.sql`, 040 taken):**
  Adds `kind TEXT NOT NULL DEFAULT 'controller'`, sets `kind = 'detector'` on
  detector-only rows, narrows any **open** mixed row to `kind = 'controller'`
  by removing detector causes, enforces class-matched causes on open rows
  (`resolved_at IS NOT NULL OR ...`) while preserving resolved history, and
  replaces `operations_incidents_one_open` on `(pop)` with
  `operations_incidents_one_open_per_kind` on `(pop, kind) WHERE resolved_at IS
  NULL`.
- **Incident open during upgrade:** Controller-only and detector-only open rows
  keep their `incident_id` and `causes`, so pre-upgrade pages resolve normally
  and the other class can open a second page immediately. A mixed open row
  keeps its `incident_id` on `controller` (closing its page when controller
  causes clear); a detector still silent after restart re-opens under
  `detector` after one heartbeat interval, avoiding an unpaged adopted row and
  permanent mixed-row code.
- **Downgrade:** One-way migration; older binaries refuse schema 41 at startup.
  Controllers sharing a database upgrade together; going back requires a
  pre-upgrade backup restore and checking provider pages opened afterward.
- **Surfaces:** `GET /v1/health/detail` replaces `operations.incident` with
  `operations.incidents` (ordered `controller`, `detector`; no legacy alias;
  upgrade dashboard with controller) and adds `kind` to `OperationsIncident`.
  WebSocket `operations_incident` adds `kind`; `websocket-provider` already
  keys by `incident_id`. Generic webhooks and PagerDuty/Opsgenie details add
  `incident_kind`; chat keeps its format per class. Prometheus metrics and
  PromQL rules do not change.

## Amendment 2026-12-26: Router session down without an active rule

When a router loses its BGP session while no attack runs, only the dashboard
and health detail show it, so operators learn of the outage during the next
attack. Add `router_session_down` to the POP's `controller` operations
incident. A session outage can prevent the next rule from reaching that router,
but it is not evidence about installed rules. Do not gate on the active rule
count, change `/v1/ready`, alter health/doctor checks, or trigger a routing
action. No new configuration setting is added.

### Peers, arming and persistence

Evaluate each complete `PeerObserver::session_status` result already passed
from reconciliation (`src/scheduler/reconcile.rs`) to `operations::speaker`,
without polling health, reading metrics, or using the truncated health `down`
list. Classify peers with `PeerStatus::{is_admin_disabled,is_up}` and
`PeerAdminState::down_state_name`:
on rustbgpd, max-prefix and crash latches count as down; on GoBGP, `pfx_ct`
counts as down. Store `down_state` only for those latch/limit states and `NULL`
for ordinary BGP FSM states (`active`, `connect`, `idle`, `opensent`,
`openconfirm`), so state churn during an outage causes no database writes or
WebSocket frames; live FSM state stays in `router_sessions`. An unrecognized
admin state (`AdminStateUnknown`) gives no reliable up/down evidence.

Arm a peer only after observing it enabled and Established. Neither speaker
can distinguish a new misconfigured neighbor from an unused example by FSM
alone; a never-up peer stays visible in health and doctor without paging. Do
not special-case any IP address. Persist armed peers and confirmed outages in
PostgreSQL keyed by `(pop, target_id, peer_address)` (migration 047), writing
only when state changes so an unchanged pass writes nothing. A peer seen up
before a controller restart or takeover still counts.

### Timers, blind reads and fencing

- Confirm each armed peer independently on successive fresh down observations
  spanning at least `max(60 s, 2 × reconciliation_interval_seconds)`, using
  monotonic sample times rather than five-second evaluator ticks over one
  snapshot. A brief restart or flap does not open an incident; an up sample
  resets onset.
- A failed, partial, stale or unsupported read is neither down nor recovered:
  reset unconfirmed onset, recovery and retirement holds while retaining armed
  membership, confirmed outages and any open cause. `speaker_observation`
  continues to report unreadable sessions under its existing rules. Planned
  restarts have no exemption, and pausing automation is not a mute.
- Clear each confirmed outage only after the same hold of fresh up samples; a
  flap resets recovery, not the incident ID. A disabled peer or one absent from
  complete successful inventories (including empty) for that hold retires
  instead and forgets its armed state, so a re-added neighbor must establish
  again.
- Only the active fence epoch evaluates and writes; a standby sends nothing and
  stale epochs are rejected. On takeover, adopt the open incident and persisted
  peers and restart all holds from new samples. A peer row counts as confirmed
  down only together with an open controller incident carrying
  `router_session_down`; an orphaned `confirmed_down` row (for example after a
  drained speaker target transfer away and back) is treated as armed and not
  down and cleared on the next commit without resetting running holds on
  periodic rereads. Commit peer state changes and
  incident transitions in one transaction; after an uncertain write, reread
  both before notifying.

### Operator output

Reuse `IncidentSignals`, `ClassSlot`, `decide_kind` and the existing operations
alert and WebSocket path in `src/scheduler/operations.rs`. Migration 047
extends both `operations_incidents` cause constraints to allow
`router_session_down` in `controller`, adds an optional `detail` text column,
and creates `router_session_peers`. One cause covers all confirmed peers. Show
the count and up to 32 sorted peer addresses (with escaped descriptions when
present) plus any latch state (`max_prefix_latched`, `session_crash_latched`,
`pfx_ct`), omitting ordinary BGP FSM states (for example: `Router sessions at
east: 2 down (192.0.2.1 (edge-1), 192.0.2.2: max_prefix_latched)`); update
incident detail without paging on membership or latch changes. Only clearing the last confirmed peer removes `router_session_down`,
sending `operations.degraded` if another controller cause remains and
`operations.recovered` on resolution. Resolution text distinguishes peers that
established again from disabled or removed peers (for example: `Router sessions
at east: 2 established again; 1 disabled, 1 removed.`) and never calls a
retired peer healthy or claims router enforcement. If `router_session_down`
clears on a speaker target that tracks none of the earlier confirmed-down peers
(for example after a target transfer), resolution text states that no down
sessions are tracked on this speaker target and recovery is not confirmed.
