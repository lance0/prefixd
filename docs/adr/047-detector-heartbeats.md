# ADR 047: Know when a detector goes silent

**Proposed, 2026-12-23. Not implemented.**

A quiet link, a stopped detector, a revoked token and a blocked callback can
all leave the same empty event list. A running collector can stop receiving
flows. Ask separately when the source checked in and when it last saw traffic.

## Decision

Opt in per `(POP, source)` in `correlation.yaml`. Under `sources.fastnetmon`,
for example, set `heartbeat_interval_seconds: 90`. Ship no watches enabled.
Monitoring works with correlation off. Send every 30 seconds; set the
maximum gap to 60–86400 seconds. Use **one interval** for both gaps: report
traffic age only on feeds expected to advance that often. A quiet feed looks
like lost input.

One silent source warrants the usual operations warning, including to opted-in
pagers. Another live source never suppresses it: matching customers, weights
or reports cannot prove both watch the same links, families and vectors.
Neither silence nor a live beat proves protection, detection quality or loss.

Only explicit beats count. Normal, outgoing, refused or replayed reports and
authentication alone never count: a human or retry can send an event without
a working check. Keep event `last_seen` separate. Automation pause leaves
monitoring on. Beats never gate or change mitigation, [open attacks](045-open-attacks.md),
correlation, leases or readiness. No ban waits for a beat or takes its lock.

## Request and cost

`POST /v1/detectors/heartbeat` with `Authorization: Bearer <ingest token>` and
`application/json` over TLS outside the isolated kit. `{"traffic_age_seconds":12}`
gives nonnegative whole seconds since progress on the sender's monotonic clock.
Use `null` for no progress yet, `{}` for liveness only. Reject duplicate and
unknown fields including source, POP and timestamps. A replay counts again:
under TLS whoever can replay the request has the token and can send a fresh
one. No clock comparison or replay window. Never queue old beats.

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
bound lookups: identity comes after SQL. Also limit before auth (5/s per
controller, burst 50, separate bucket). Stagger senders. Bursts still
can delay auth in the shared ten-connection pool. Credential reads have nine
permits and yield the last slot. No new pool, worker or batching. A flood
without valid tokens can use up the pre-auth bucket: real beats then get `429`
and the source is reported silent. That warning is right, since its beats do not
arrive, and bans keep their own limit.

## What the controller remembers

Keep only local monotonic watch start, last accepted receipt and traffic age
per watched source. At each check add elapsed time since receipt to reported
age. Until first progress, count from watch start, not each null. Once a source
reports traffic, missing data cannot renew it: age the previous evidence.
While silent, report silence, not a new traffic fault. Neither silence nor a
liveness-only beat clears an existing traffic fault.

Start, takeover and first enable give a full interval in `waiting`, even for a
source never connected. Fence loss discards samples; refuse late results from
the old [tenure](042-controller-fence.md). If the database cannot verify tokens,
reset all watches to waiting. While unavailable, let the existing five-second
check try one bounded token lookup; restart the interval when the store answers,
even if no detector returns. Rejection of a revoked token is an answer, not an
outage. Wall-clock jumps do not age receipts. Unchanged reloads preserve them.
For maintenance remove the interval and reload. Removing a source also retires
its watch; re-enabling starts fresh.

A restart can delay detection by a full interval plus one check. More frequent
restarts can hide silence. Show uptime, waiting since reset and last beat
**since this controller started** in authenticated health detail, `prefixdctl status`,
[doctor](041-doctor.md) and Detectors. Show source, limit and ages; after reset
show “no beat yet”, never prior history. Doctor fails overdue checks (10);
waiting is unobserved (11 unless a failure wins). Count watches by fixed state
only: `prefixd_detector_watches{state}` and `prefixd_detector_traffic{state}`.

## Incidents

Extend the [existing evaluator](../../src/scheduler/operations.rs) and cause text.
The only migration adds `detector_silent` and `detector_traffic_stale` to the
[031 constraint](../../migrations/031_operations_incidents.sql) in a new file.
Every five seconds after first reconciliation, any overdue watch confirms its
cause. Unknown or waiting neither opens nor clears. Adopt the open POP incident
on takeover. Clear each cause only after fresh evidence or explicit retirement
for all affected watches and the existing healthy hold (at least 60 seconds or
two reconciliation intervals, whichever is longer). Dry-run only displays state.

Keep [post-commit alerts](../how-to/alerting.md#send-operational-incidents):
`operations.degraded` on open or cause change, `operations.recovered` on final
clearance. One incident per POP. Name up to three affected sources and count
the rest: “pop-a: fastnetmon missed its 90 s heartbeat; check process, path and
token” or “Heartbeat received; no counter progress for 90 s.”

## Alternatives

- Last-event alerts page on quiet days. Prometheus process checks alone miss a revoked grant.
- Polling detectors needs credentials and tests the opposite direction.
- Durable clocks could preserve exact history across restarts. Checkpoints, writer
  handoff and batching cost more than one fresh interval at this scale.

## Implementation and pass bars

1. **Config and endpoint.** Validate startup, check, reload and editor round trips.
   Test all modes, scopes, POPs, rotation, limits and 3/50-source costs. No lost
   ban quota, lifecycle lock or secret leakage. No interval means no alert.
2. **Incidents and displays.** Stop one of two sources, revoke its token or block
   its path: same single incident by interval plus one check. Restart, failover,
   pause, clock jumps and store loss cause no false open or recovery. Test never
   connected, retirement, concurrent causes, doctor exits and bounded metrics.
3. **Senders.** Independently of ban scripts, run a 30 s systemd timer checking
   the [FastNetMon service](https://fastnetmon.com/wp-content/uploads/2023/07/fastnetmon_community_book_20_jul_2023.pdf)
   and loopback [metrics](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L3312-L3350).
   Track increases in [`fastnetmon_netflow_ipfix_all_protocols_total_flows`](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/netflow_plugin/netflow_collector.cpp#L156-L157) or
   [`fastnetmon_sflow_flow_samples`](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/sflow_plugin/sflow_collector.cpp#L113); baseline on reset. A stopped process sends
   nothing. With no progress send the increasing age or null, never zero on
   reset. Bound POST to 2 s; on failure do nothing until next tick. Enable
   loopback metrics and a companion for the [dry-run kit](../tutorials/fastnetmon-starter.md).
   Repeat with that service and an isolated enforced controller: stopping opens
   one incident by interval + 5 s; starting with flows clears after the hold.
   Stop flows alone: report stale traffic while beats continue. Route only firing
   [Watchdog](https://github.com/prometheus-operator/kube-prometheus/blob/main/manifests/kubePrometheus-prometheusRule.yaml)
   to a [dedicated webhook](https://prometheus.io/docs/alerting/latest/configuration/#webhook_config)
   with fixed `{}` payload, bearer file, `send_resolved: false`, group interval
   15 s and [repeat 30 s](https://prometheus.io/docs/alerting/latest/configuration/#route).
   Verify repeats and silence on Alertmanager 0.35.1, never attack ingestion.

Compare live rules, deadlines, speaker calls and readiness with monitoring off
throughout, including normal TTL expiry. Any difference fails.
