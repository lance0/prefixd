# ADR 047: Know when a detector goes silent

**Proposed, 2026-12-23. Not implemented.**

A quiet link, a stopped detector, a revoked token and a blocked callback all
leave the same empty event list. A running collector can stop receiving flows.
Ask when the source last checked in and when it last saw traffic. Neither
answer establishes detection quality or router enforcement.

## Decision

Monitor `(POP, source)`, not a host or token. Example `correlation.yaml`:

```yaml
sources:
  fastnetmon:
    heartbeat: {interval_seconds: 90, traffic_timeout_seconds: 180}
  alertmanager:
    heartbeat: {interval_seconds: 120}
```

`interval_seconds` is the **maximum gap**, not the send period. Send every
30 seconds or faster, leaving room for a missed send. Accept 60–86400 seconds;
the optional traffic timeout must be at least the gap and at most 86400.
Use it only on links expected to carry traffic. Reject incomplete settings,
invalid token source names and more than 256 watched sources per POP. Validate
startup, `--check`, reload and correlation PUT alike. Preserve settings through
GET, editing and save. Monitoring works even with correlation disabled.

Without a heartbeat block there is no expectation, incident or periodic work
for that source. Ship none enabled. Never use either observation to admit,
block, delay, refresh, extend or withdraw a rule, end an [open attack](045-open-attacks.md),
change confidence, renew a lease or determine readiness. Automation pause stops
neither collection nor evaluation: knowing whether reports can arrive still matters.

### One silent source is enough

Send the usual operations **warning** to every `operations: true` destination,
including pagers. Another live detector never suppresses it. Weights, customers
and past reports cannot establish common links, families or vectors. Even
silence from all sources does not establish loss of protection.

Only an accepted heartbeat counts. Bans, unbans, batch items, outgoing reports,
duplicates, refusals, corroborators, previews and authentication alone never
reset the timer. Humans and retries can generate reports without a working
periodic check. Keep source activity and its `last_seen` separate.

### Wire contract and identity

`POST /v1/detectors/heartbeat`, one Bearer header, JSON over TLS outside the isolated kit:

```json
{"pop":"pop-a","sent_at":"2026-12-23T10:00:00Z","last_traffic_at":"2026-12-23T09:59:51Z"}
```

Require the local POP and RFC 3339 UTC `sent_at`. Reject duplicate or unknown
fields including `source`. `last_traffic_at` timestamps observed progress, not
the scrape. Reject values after `sent_at`. Null means no progress yet; absent
means no measurement. Neither erases past evidence.

Extend [ADR 034](034-source-bound-api-tokens.md) in `credentials` only.
Check token format, hash lookup, expiry, revocation, ingest scope and POP on
every request. Credit only its bound source. An unbound POP grant still works
at any POP; matching the body POP catches misrouting, not misuse. Bind tokens
per site. No session fallback, Admin, operator token or adapter signature.
Reject watches under `none` and `mtls`: both supply operators, not source
grants. The former `bearer` mode stays invalid.

Rotation keeps the same clock. Two senders with grants for the same source
**can mask each other**. Use distinct source names and grants for independent
checks. Fixed-name adapters cannot distinguish two instances under one name.
A bearer token holder can invent fresh evidence; this is not attestation.

Accept `sent_at` from 15 seconds behind to 5 seconds ahead of receipt, strictly
newer than the durable source watermark across rotation and takeover. Only
controller receipt advances liveness. Replays refresh neither clock. Retain
watermarks across disable/re-enable for at least the 20-second replay window.

Return empty `204` after commit. Use [standard errors](040-api-error-codes.md):
`400` invalid body/time, `401` missing/invalid/expired/revoked token, `403`
wrong mode, scope, POP or unwatched grant, `409` replay, `413` over 1 KiB,
`415` wrong media type, `429` busy, `503` standby, uncertain clock or store
unavailable. A lost reply is not proof of rollback. Register the route, schema,
errors and token exception in OpenAPI, API reference and route sweeps. No
secrets, raw body, labels from the sender or database errors in diagnostics.

### Keep heartbeats off the ban path

Ordinary token extraction reads PostgreSQL and can write `last_used_at`.
Bypass sessions and stamping, not token validation, request IDs or the
[controller fence](042-controller-fence.md). Limit separately to 64 requests/s,
burst 256, 256 outstanding per controller, one second to answer. Shed excess
immediately. No ingest quota, lifecycle lock, ban pool checkout, per-beat
audit or config guard over I/O. Publish watch lists to the worker.

Reserve one separate PostgreSQL connection per active controller with watches.
No fallback to the ban pool. No watches means no worker or connection.
Every 250 ms drain up to 256 requests: one indexed lookup for all hashes and
one conditional upsert for the newest valid sample per key in one transaction.
Reject duplicates. Allow 500 ms for checkout and preparation. At 256 sources
every 30 s expect 8.5 requests/s, at most four batches/s, one row per watch.
PostgreSQL still shares CPU and storage; isolation bounds work, not disk latency.

On store failure fail closed, shed requests and probe once per five seconds,
not once per sender. No cached authorization, queued retries or catch-up burst.
Never cancel a sent COMMIT to meet an HTTP deadline. On uncertain outcome
reread before publishing. Fence each batch and serialize writer generation
changes on a per-POP monitor row. Check the durable generation under that lock
so a prior tenure or replaced configuration cannot publish over a successor.
Do not hold this lock while sending alerts or waiting for another controller.

### Count only time the controller could observe

Persist per-POP elapsed time and its value at enrollment, receipt and traffic
progress per source, plus UTC display times and sender watermarks. Accumulate
monotonic time only while active and able to verify and store beats. Checkpoint
on each batch and before each five-second evaluation, even with no requests.

- First enable starts a full interval in `waiting`, even if no token exists.
  Never connected is `silent` at the deadline. An unchanged reload preserves
  history; changing a limit compares the new limit with the existing age.
- A beat resets silence. Traffic starts aging at enrollment. Only advancing
  traffic timestamps since enrollment earn credit:
  `remaining = max(0, timeout − (sent_at − last_traffic_at))` at receipt.
  Repeated old timestamps, counter resets and missing samples give no credit.
  At the traffic deadline distinguish `no_progress` from `measurement_unavailable`.
  Show traffic as unknown while silent; do not infer a second failure from silence.
- On restart, promotion, lost fence, database failure, sustained local overload
  or a missed check, mark the observation window unknown. A refused token or
  isolated rate rejection never suspends the clock.
  Resume from the last committed elapsed time, never subtract wall clocks or
  count downtime. Discard uncheckpointed time (normally at most five seconds).
  Compare wall and monotonic deltas; a jump beyond the skew allowance or an
  implausible stored future watermark requires clock correction. Never reset a
  watermark to accept an old packet. Display the observation gap.
- After a blind period allow one sender cycle plus skew (35 seconds) before
  declaring **new** failures. Continue aging during that grace. Do not reset
  enrollment, deadlines or an existing cause. A healthy sender can reconnect;
  a still-missing one remains overdue. No observation can establish a failure
  that began and ended entirely during downtime. A standby accepts no writes.
- For maintenance remove the heartbeat block and reload; keep the source and
  its policy. Removal of the source also retires its watch. Show monitoring
  disabled, not a successful beat. Re-enable starts a new expectation. Retire
  old rows after the replay window. Keep the same config on takeover hosts.

### Incidents and operator evidence

Extend the [existing evaluator](../../src/scheduler/operations.rs), not a second
pager. Add `detector_silent` and `detector_traffic_stale` to Rust validation,
text and the PostgreSQL cause constraint in a **new** migration, never edit
[031](../../migrations/031_operations_incidents.sql). Include watch storage,
upgrade ordering and old-binary refusal in the migration plan.

Every five seconds after the first reconciliation pass, read the worker's
current-tenure snapshot without waiting. Any overdue source confirms its cause
immediately. Unknown evidence neither opens nor clears it and prevents a clean sample.
Keep a previously confirmed traffic problem through silence. Clear only after
all affected watches have fresh evidence or were explicitly retired, using the
existing healthy hold of `max(60 s, 2 × reconciliation interval)`. Retirement
ends an expectation, not proof of restored flows. Adopt open causes on takeover;
never recover from an empty local cache. Keep one incident per POP, even when
another cause joins. A different silent source under the same cause changes the
live list, not the incident ID or notification count.

Keep [post-commit delivery](../how-to/alerting.md#send-operational-incidents):
`operations.degraded` on open or cause change, `operations.recovered` only on
last clearance. Delivery is at most once. Example: “pop-a: no heartbeat from
fastnetmon for 95 observed seconds (limit 90). Check process, path and token.”
For stale traffic say “Heartbeat received; no recent counter progress” or
“Traffic measurement unavailable.” Include up to three configured names and a
remaining count; recovery says the condition cleared, not that traffic is safe.

Show all watches on authenticated health detail, `prefixdctl status`,
[doctor](041-doctor.md) and Detectors: source, limits, last receipt and traffic
UTC or never, observed ages, state and gaps. Doctor fails overdue checks (10),
marks waiting or unknown unobserved (11 unless another failure wins), and omits
disabled checks. Preserve public liveness, readiness and standby semantics.
Dry-run shows observations but never sends or persists operations incidents.
Expose `prefixd_detector_watches{state}` and `prefixd_detector_traffic{state}`
as counts over fixed enums, including unknown, and `prefixd_detector_heartbeats_total{result}`
for accepted, invalid, denied, replay, busy or unavailable. Zero empty buckets;
no source, token, address, error string or timestamp labels.

### Senders

- **FastNetMon Community.** Run an independent systemd timer every 30 seconds.
  Check [the service][book] and scrape its loopback [Prometheus endpoint][conf]
  at `GET /metrics`. For 1.2.9 use the [exported prefix][metrics] with
  [`netflow_ipfix_all_protocols_total_flows`][flows] ([v5 increment][v5]) or
  [`sflow_flow_samples`][sflow], not UDP packets or the ban list. Baseline on
  first read, process change or counter decrease. Timestamp only an increase.
  A stopped process sends nothing; an active one with a failed scrape sends
  liveness only. Never expose the port publicly. The [starter kit][kit] has
  metrics off and no systemd: opt in to loopback metrics and a companion in the
  same network namespace. Require a responding daemon there, not a live helper.
- **Alertmanager.** [Watchdog][watch] is an always-firing Prometheus rule, not
  an automatic Alertmanager feature. Give it an exclusive [route][route] with
  `group_wait: 0s`, `group_interval: 15s`, `repeat_interval: 30s` (default 4h).
  Use a dedicated [webhook][hook], `send_resolved: false`, bearer credentials
  file and custom JSON `payload` with fixed POP and [template `now`][now]
  as UTC `sent_at`. Never use the constant `StartsAt` or the attack
  adapter. This tests repeated notification delivery, not fresh flow collection;
  silencing Watchdog looks like path loss. Qualify the template on 0.35.1.
- Read secrets from protected files. Bound each POST to two seconds, no redirects.
  On failure the timer exits; send a fresh sample next tick. No shared queue,
  lock, retry or call from a ban script. Keep Alertmanager's own retries confined
  to the Watchdog group; never route a resolved or mixed group as a heartbeat.

## Alternatives

- Last-event Prometheus rule: a quiet day would page.
- Prometheus process probe: misses a revoked token or broken delivery path.
- Controller polling: needs detector credentials and tests the opposite direction.

## Implementation slices and pass bars

1. **Storage and clock.** Replay migrations on populated PostgreSQL. Controlled
   restart, failover, clock steps, pause and outage cause no false incident or
   false recovery. Preserve overdue age, reject a late old writer and show unknown.
2. **Config and API.** Ship validation, editor round trip, OpenAPI and route
   sweeps together. Exercise every mode, role, wrong POP, rotation, replay and
   future time. At 256 synchronized senders and during outage, assert the work
   bounds above and zero lifecycle acquisitions or ban-pool queries by heartbeats.
3. **Incidents and displays.** Stop one of two senders: one warning within the
   gap plus one check. Revoke its token or block its path: same cause. Restore
   beats: clear after the hold. Test concurrent causes, never-connected, removal,
   both doctor exits, metric bounds and no secret leakage on any surface.
4. **Sender recipes.** Stop and start the starter FastNetMon service. Verify
   silence and return in dry-run. Repeat with that service against an isolated
   enforced test controller and mock speaker: one incident by interval + 5 s,
   recovery after the hold. Stop flows only: report stale traffic while beats
   continue. Verify Watchdog repeats and silence with real Alertmanager.

Each slice needs a failing control. Compare live rules, deadlines, readiness
and speaker calls with monitoring off, including normal TTL expiry. Any difference
fails. Timing assumes continuous observation and a responsive incident store;
it bounds detection, not delivery to a remote pager.

[book]: https://fastnetmon.com/wp-content/uploads/2023/07/fastnetmon_community_book_20_jul_2023.pdf
[conf]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon.conf#L370-L377
[metrics]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L3312-L3350
[flows]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/netflow_plugin/netflow_collector.cpp#L156-L157
[v5]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/netflow_plugin/netflow_v5_collector.cpp#L118-L119
[sflow]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/sflow_plugin/sflow_collector.cpp#L111-L114
[kit]: ../tutorials/fastnetmon-starter.md
[watch]: https://github.com/prometheus-operator/kube-prometheus/blob/main/manifests/kubePrometheus-prometheusRule.yaml
[route]: https://prometheus.io/docs/alerting/latest/configuration/#route
[hook]: https://prometheus.io/docs/alerting/latest/configuration/#webhook_config
[now]: https://prometheus.io/docs/alerting/latest/notifications/#functions
