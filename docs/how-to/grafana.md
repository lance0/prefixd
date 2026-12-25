# Grafana Dashboards

prefixd includes pre-built Grafana dashboards for monitoring operations and security.

## Prerequisites

- Grafana 9.0+ (tested with 10.x)
- Prometheus datasource configured
- prefixd `/metrics` endpoint scraped by Prometheus

Default Compose scrapes `prefixd:8080` on its private network. The API listener is
not published, and nginx and the dashboard proxy do not expose `/metrics`.
Prometheus (`127.0.0.1:9091`) and Grafana (`127.0.0.1:3001`) bind host loopback;
use an operator-controlled tunnel or authenticated proxy for remote access.

## Import Dashboards

### Via Grafana UI

1. Go to **Dashboards** → **Import**
2. Upload JSON file or paste contents from:
   - `grafana/prefixd-operations.json`
   - `grafana/prefixd-security.json`
3. Select your Prometheus datasource
4. Click **Import**

### Via Grafana API

```bash
# Import operations dashboard
curl -X POST http://admin:admin@localhost:3001/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @grafana/prefixd-operations.json

# Import security dashboard
curl -X POST http://admin:admin@localhost:3001/api/dashboards/db \
  -H "Content-Type: application/json" \
  -d @grafana/prefixd-security.json
```

## Dashboards

### Operations Dashboard

**UID:** `prefixd-operations`

Monitor system health and performance:

| Panel | Description |
|-------|-------------|
| Active Mitigations | Current active count from an instant query; hidden when the active controller loses its fence |
| BGP Sessions by Backend | Fresh successful peer observation only: supported observation with zero failure streak and completion within `F` on the active controller; stale retained values are hidden |
| HTTP Request Rate | Current requests per second: a 5-minute rate evaluated as an instant query |
| In-Flight Requests | Concurrent request count from an instant query |
| Active Mitigations by POP | Time series breakdown |
| Mitigation Lifecycle | Created/expired/withdrawn rates |
| BGP Announcement Latency | p50/p95/p99 by backend |
| HTTP Request Latency | p50/p95/p99 histogram |
| HTTP Response Codes | 2xx/4xx/5xx breakdown |
| Reconciliation Runs | Success/failure rates |
| Speaker Capabilities | Backend support, separate from current health and lease state |
| Fence by Domain | Active or standby state grouped by the trusted `fence_domain` scrape label; the fence stays `1` while draining, so see Controller Draining |
| Operational Monitoring | Operational alert gate from `prefixd_operational_monitoring_enabled`: `1` enforced; `0` in dry run or while draining for shutdown |
| Controller Draining | `prefixd_controller_draining`: `1` after the shutdown signal while draining and `0` otherwise, including standby; distinguishes shutdown from dry run |
| Observation Freshness Limit | Configured `F = max(120 s, 3 x reconciliation interval)` |
| Withdrawal Backlog | Pending count and sample success; pending only appears on a fresh successful sample, and overdue is the oldest pending age in Withdrawal Ages |
| Withdrawal Ages | Oldest pending age (fresh sample only, and only after a successful sample begun after the first completed pass in this active tenure; 120 s or more is overdue) and age since last success, in seconds |
| Speaker Observation Ages | Failure span (supported observations, kept across slow failures) and last completed age, in seconds |
| Speaker Observation Counts | Supported flag and consecutive failure count (supported observations; reset only by a successful observation in the same tenure) |
| Reconciliation Freshness | Failure span (kept across slow failing passes) and last completed age, in seconds |
| Reconciliation Failures | Consecutive failed pass count (reset only by a successful pass in the same tenure) |

### Security Dashboard

**UID:** `prefixd-security`

Monitor attack events and policy enforcement:

| Panel | Description |
|-------|-------------|
| Events (24h) | Total events ingested |
| Rejected Events (24h) | Events rejected by policy |
| Guardrail Rejections (24h) | Safety limit triggers |
| Escalations (24h) | Always zero; escalation is not implemented |
| Events by Source | Breakdown by detector |
| Events by Vector | Breakdown by attack type |
| Guardrail Rejections by Reason | TTL, quota, prefix, safelist |
| Event Rejections by Reason | Duplicate, rate limit, etc. |
| Escalations | Always zero; escalation is not implemented |
| System Events | Config reloads, DB errors |

## Prometheus Configuration

Add prefixd to your `prometheus.yml`, matching
[`grafana/prometheus.yml`](../../grafana/prometheus.yml):

```yaml
scrape_configs:
  - job_name: 'prefixd'
    static_configs:
      - targets: ['prefixd:8080']
        labels:
          fence_domain: default
    metrics_path: /metrics
    scrape_interval: 15s
```

### Multi-POP grouping with fence_domain

Several POPs or speaker targets can share one Prometheus job. Grouping must not
use the application `pop` label, because that label comes from metric content
and can collide with scrape labels or another application. Instead, attach the
trusted static scrape label `fence_domain` to each target:

- Use one `fence_domain` value per deployment/POP/speaker target. Do not reuse
  one value for unrelated POPs or targets.
- Give the active and standby controllers for that same deployment/POP/target
  the same `fence_domain` value. They compete for one POP fence, so one domain
  has at most one active member; grouping keeps a standby from masking or
  duplicating the active controller.
- Rules group by `(job, fence_domain)`. The fence gauge itself is unlabelled by
  the application, so the label must come from static target metadata.
- If you omit `fence_domain`, every scraped prefixd target in the job remains
  one legacy single-domain group. Existing single-POP deployments keep working,
  but a multi-POP deployment without the label merges its POPs and can hide one
  POP's fault behind another. Add the label before scraping multiple POPs in
  one job.

For example, two POPs in one job, with both controllers for the first POP
sharing its domain:

```yaml
scrape_configs:
  - job_name: prefixd
    static_configs:
      - targets: ['prefixd-a1:8080', 'prefixd-a2:8080']
        labels:
          fence_domain: pop-a
      - targets: ['prefixd-b:8080']
        labels:
          fence_domain: pop-b
```

The rules expect the scrape job to be named `prefixd`. A separate job scraping
a different application cannot join the operational rules because target joins
use `(job, instance, fence_domain)`. Keep target identity stable across
controller restarts.

## Alert Rules

### Availability alerts

[`grafana/prometheus-alerts.yml`](../../grafana/prometheus-alerts.yml) ships
availability, [operational](#operational-alerts), [delivery](#delivery-alerts),
[export](#export-alerts), [paused automation](#paused-automation-alert) and
[replacement-conflict](#replacement-conflict-alert) rules, loaded by the Compose
Prometheus through `rule_files` in
`grafana/prometheus.yml`. They expect the scrape job to be named `prefixd`.
TTL expiry, withdrawals and reconciliation need a running controller that
holds its POP's fence, so monitor it independently of BGP health:

| Alert | Fires when | Why it matters |
| --- | --- | --- |
| `PrefixdDown` | `up{job="prefixd"} == 0` for 2 minutes | Controller TTL cleanup stops; leased routes may lapse and unleased routes can remain |
| `PrefixdLeasedMitigationsAtRisk` | A target is down or its renewal is overdue, with a positive last leased count from the past hour, for 15 seconds | Leased FlowSpec and blackholes may lapse while mitigation intent remains active |
| `PrefixdNotReady` | Every scraped process in one `(job, fence_domain)` group reports `prefixd_controller_fence_active` 0 for 2 minutes | No controller in that deployment/POP/target admits, expires, withdraws or reconciles routes; bounded lease renewal may continue |
| `PrefixdFenceSeriesMissing` | An `up{job="prefixd"} == 1` target reports no `prefixd_controller_fence_active` sample for 2 minutes | Active or standby state is unknown, not zero; missing fence does not confirm an active controller, and a healthy peer in the same domain does not hide it |
| `PrefixdDrainStalled` | An `up{job="prefixd"} == 1` target reports `prefixd_controller_draining` `1` for 2 minutes (severity warning) | The controller received a shutdown signal and has not exited; the default 30-second drain plus up to 30 seconds closing open connections fits within 2 minutes, while a longer `drain_timeout_seconds` or a hung drain needs a matching adjustment or investigation |
| `PrefixdBlackholesWhileDegraded` | In one `(job, fence_domain)` group, no controller is up and active for 2 minutes, and `prefixd_mitigations_active{action_type="blackhole"}` was above zero when the last active controller was last seen (within 3 days, at 5-minute resolution) | Unleased blackholes can stay announced until prefixd returns or an operator withdraws them; leased blackholes may lapse |

`PrefixdNotReady` and `PrefixdBlackholesWhileDegraded` are grouped by
`(job, fence_domain)`, never by `job` alone. A healthy active POP does not hide
a standby-only POP in the same job, and a standby controller alongside an
active controller in the same domain does not suppress or duplicate the
domain's alert. `PrefixdFenceSeriesMissing` checks every up target, so a
healthy controller in the same domain cannot hide a target whose fence series
is missing; missing is unknown, not a standby vote. The blackhole lookup
follows the same `fence_domain` group and treats an absent series as missing,
not zero. The legacy single-domain fallback applies when `fence_domain` is
absent.

During a planned shutdown the controller stops accepting new work and reports
`prefixd_controller_draining` `1` while it drains. Its metrics endpoint still
answers, and `prefixd_controller_fence_active` stays `1` because the fence
remains held; `PrefixdNotReady` therefore does not treat a draining controller
as standby. The controller reports `prefixd_operational_monitoring_enabled`
`0` from the shutdown signal because it stops publishing operational samples
during the drain, so controller-derived operational alerts stay quiet for the
planned stop. `PrefixdDrainStalled` warns when an up target has reported
draining for 2 minutes, naming the instance that has not exited. The default
`shutdown.drain_timeout_seconds` is 30 seconds (the shipped Compose configs
use 5), followed by up to 30 seconds for open connections to close, which fits
inside that window; raise the rule's `for` or otherwise tune it if you
configure a longer drain. A process killed during the drain reports `up=0`
and is covered by `PrefixdDown` after 2 minutes instead.

The leased alert retains `job`, `instance` and `pop`: another healthy controller
does not hide the affected instance. It stays target-level and independent of
the operational rules below, so a controller, database or observation fault
cannot inhibit this urgent lease-risk signal. It uses the last successful leased-intent
inventory, including explicit zero after the last leased mitigation ends. A
database read failure retains the previous count; an unreadable inventory is
never an empty one. Unleased rules, pending admissions, dry-run simulations and
other injection owners do not count. There is no sample before the first
successful inventory read, and an admission followed by an outage before that
read is not covered. After a restart, the previous process's last count remains
usable for one hour until a successful new inventory replaces it.

Each metrics scrape computes whether renewal is overdue using the keeper's
monotonic clock, so a stalled renewal task cannot hide behind a retained
`live` state. The signal becomes true after two renewal intervals without a
successful add, renewal or live-lease adoption, or when renewal is stopped or
no generation is held. A renewing standby does not trigger it. It stays
independent of speaker confirmation reads and of the `estimate_lapsed`,
`unknown` and confirmed `expired` lease states, so a failed or unsupported
confirmation still leaves local renewal risk visible. With the default
60-second lease, two intervals are 40 seconds; the 15-second hold and scrape
and evaluation delays mean notification is not guaranteed before expiry.
Shorter leases need correspondingly faster monitoring to warn before expiry.

The `prefixd_injection_lease_state{state}` gauge is one-hot over `none`, `live`,
`renewal_failing`, `estimate_lapsed`, `expired`, `unknown`, `not_renewing`
and `standby`, built from one snapshot per scrape matching health detail.
`expired` now means a complete owner read from the speaker confirmed the held
generation is no longer live. An elapsed local estimate is `estimate_lapsed`
until confirmed, and a failed, malformed, stale or unsupported read is
`unknown`; both have no remaining countdown. Update monitors keyed only on
`state="expired"` to also match `estimate_lapsed` and `unknown` (and the
health reasons `lease_estimate_lapsed` and `lease_unknown`), or use the
independent `prefixd_injection_lease_renewal_overdue` gauge. The shipped
`PrefixdLeasedMitigationsAtRisk` alert needs no change. Confirmation reads
change no routing, renewal schedule or TTL bound.

The shipped scrape and evaluation intervals are 15 seconds. A failed scrape
can trigger after two failed samples; a single failed sample that recovers
before the hold ends stays quiet. The down branch remembers the last leased
count for one hour, then clears even if the outage continues; `PrefixdDown`
still fires. Removing a target from Prometheus discovery is not a failed scrape
and is not covered by `PrefixdDown`; configure expected targets and
`PrefixdTargetMissing` below to detect it. Keep a stable target identity across
controller restarts. This alert reports retained intent and renewal risk, not
confirmed route loss or router enforcement. Restore the controller, then check
database connectivity, lease health and current speaker state.

The blackhole gauge counts database state, not routes on the speaker. Route
these alerts to whoever can restart prefixd or withdraw a blackhole on the
speaker. Restarting prefixd expires overdue blackholes, and startup
reconciliation removes routes left behind by terminal rows. A blackhole
withdrawn by hand on the speaker must also be withdrawn in prefixd once it
returns, or reconciliation re-announces it until its TTL passes. Check the
rules and their unit tests with a pinned Prometheus image. `just alerts`, part
of `just gate` and CI, runs the same commands:

```bash
docker run --rm -v "$PWD/grafana:/rules:ro" --entrypoint promtool \
  prom/prometheus:v3.15.0 check rules /rules/prometheus-alerts.yml
docker run --rm -v "$PWD/grafana:/rules:ro" --entrypoint promtool \
  prom/prometheus:v3.15.0 test rules /rules/prometheus-alerts.test.yml
```

### API token expiry alerts

Load the shipped rules with the matching controller and check the Alerts
page in Prometheus. Route warnings to the credential owners and critical
alerts to the on-call team in Alertmanager. Loading the rules alone does
not send notifications. These alerts work in `credentials` mode, including
dry run, without an open dashboard or a prefixd webhook destination.

| Alert | Condition for two minutes |
| --- | --- |
| `PrefixdApiTokenExpiredIngest` (critical) | At least one ingest token expired in the last 14 days and has a recorded use in that period. |
| `PrefixdApiTokenExpiring` (warning) | A token expires within 14 days, or expired in the last 14 days and does not meet the critical condition. |
| `PrefixdApiTokenExpiryMonitoringUnavailable` (warning) | An enabled target has no successful sample or its last success is over 180 seconds old. |

The rules use the [last successful counts](../reference/api.md#api-token-expiry)
for up to 180 seconds, even after a failed read. They take the maximum per
job, fence domain, scope and window across eligible replicas. Do not sum
domains: an unbound credential and its last-use stamp can span multiple POPs.
For a monitoring warning, check the scrape, controller clock, database
connectivity and lock waits. Keep availability alerts enabled for down targets.

1. As an Admin, open **Settings → Access → API tokens** or run `prefixdctl tokens list`
   locally. Match scope, POP, expiry and last use. A stamp records authentication,
   not event delivery. Writes are best effort and throttled to once a minute.
   No stamp does not mean no clients.
2. Contact the owner and check whether the detector can still submit events.
   An expired credential can interrupt ingest; it does not prove an attack
   went unmitigated or that BGP failed.
3. Create a replacement with the same scope, source and POP binding. Install
   it on every client, reload them and verify authenticated delivery. Revoke
   the old credential only after confirming the switch. Issuance alone does
   not clear its count. Expired rows age out of the alert after 14 days, so
   a cleared alert alone does not prove delivery recovered.

### Bans outside customer inventory

`PrefixdBanNotOwned` warns when `prefixd_events_not_owned_total` increases
over ten minutes, including in dry-run. It keeps the instance, fence domain
and source labels. A flat counter clears the warning after the increase
leaves the window. Prometheus needs a baseline scrape to see the first rise.

Inspect `GET /v1/events?outcome=not_owned`, then run
[`prefixdctl inventory coverage`](../reference/cli.md#inventory-coverage)
against a fresh export. To silence expected reports in Alertmanager, match
`alertname="PrefixdBanNotOwned"` and the `source` label. Silencing `other`
affects every source outside the three built-in names.

### Operational alerts

Prometheus evaluates the `prefixd-operations` group. These alerts do not
use prefixd's webhook destinations. Group related alerts by `job` and
`fence_domain` in Alertmanager. Monitor the database independently.

The controller-derived rules below apply only to an active enforced controller:
the `prefixd:operational_active` recording rule selects targets reporting
`prefixd_operational_monitoring_enabled == 1`,
`up{job="prefixd"} == 1` and `prefixd_controller_fence_active == 1`.
`prefixd_operational_monitoring_enabled` is `1` only for an enabled enforced
controller; it is `0` in dry run and also during a shutdown drain, where the
controller stops publishing operational samples while still holding the fence.
Dry run still samples local intent, speaker observation and pass results;
neither dry run nor a draining controller triggers these operational alerts,
but the availability rules above still apply. `prefixd_controller_draining` is
`1` only while draining and `0` otherwise, including standby and dry run, so
draining is not mistaken for dry run. `PrefixdTargetMissing` is a
scrape-presence check described under
[Expected targets](#expected-targets) and is not gated by controller mode.
`prefixd_operational_monitoring_enabled`,
`prefixd_controller_draining` and `prefixd_observation_freshness_seconds` are
reported by scraped controllers, including standby; withdrawal and stream
gauges are absent on standby, and the rules also require the fence, so a
standby alongside an active controller neither fires nor hides the active
controller. Missing gauges before the first sample or observation are unknown,
never zero.

| Alert | Fires when | Why it matters |
| --- | --- | --- |
| `PrefixdTargetMissing` | An expected `prefixd_expected_controller{job,fence_domain}` series has no matching `up{job="prefixd"}` series for 2 minutes | A target removed from discovery is not a failed scrape and sends no `up=0`; its controller and TTL cleanup may have stopped |
| `PrefixdBGPDown` | An active enforced controller has `prefixd_bgp_session_up{job="prefixd"} == 0`, supported fresh observation (`time() - last_completed <= F`), and zero consecutive observation failures for 1 minute | A speaker BGP session is down. This does not require active mitigations and does not prove router forwarding failed; check the speaker session and routing configuration |
| `PrefixdQuotaNearLimit` | An active enforced controller has `prefixd_quota_usage / prefixd_quota_limit >= 0.75` for a nonzero limit, with `prefixd_quota_read_ok == 1` and a successful sample timestamp within 60 seconds, for 2 minutes | Active quota usage is close to a configured FlowSpec or blackhole limit; new rules may soon be refused |
| `PrefixdQuotaRefused` | `increase(prefixd_event_rule_quota_rejections_total[5m]) > 0` on an active enforced controller | An event rule was refused because an active quota was full; inspect the event audit and quota |
| `PrefixdWithdrawalsOverdue` | `prefixd_withdrawal_oldest_age_seconds >= 120`, last successful withdrawal sample at most 60 seconds old, after at least one completed reconciliation pass in the current active tenure, for 30 seconds | Pending withdrawals past the threshold may leave routes installed until retried; the oldest age is withheld until a successful sample begun after the first completed pass, and the 30-second hold lets the first pass after an upgrade or failover drain pre-existing overdue requests without paging. Later passes do not reset that gate, and freshness uses the last success time rather than `sample_success == 1`, so alternating failed samples cannot suppress the alert while the last success is under 60 seconds old; a missing first pass still fires `PrefixdReconciliationMissing` |
| `PrefixdWithdrawalSampleStale` | The last successful withdrawal database sample is older than 60 seconds | Last-good backlog counts may be retained but are stale after a failed sample, database outage, saturated pool or stalled aggregate task; once this fires, overdue no longer pages from retained data |
| `PrefixdWithdrawalSampleMissing` | An active enforced controller has `prefixd_operational_active_seconds > 60` and no successful withdrawal sample since this active epoch started | The withdrawal backlog has no usable evidence; a retained older success is reported by the stale rule instead |
| `PrefixdSpeakerObservationFailing` | A supported observation has at least 2 consecutive errors with `prefixd_speaker_observation_failure_span_seconds >= 60` | Speaker observation is failing; this can be a bad response, auth error or malformed peer, not proof the daemon or peers are down. The streak is kept across slow failures and reset only by a success in the same tenure; `PrefixdSpeakerObservationStalled` independently reports a stalled completion |
| `PrefixdSpeakerObservationMissing` | An active enforced controller has `prefixd_operational_active_seconds > F` and no completed speaker observation | Observation never completed after the active start; missing is unknown, not healthy or unsupported |
| `PrefixdSpeakerObservationStalled` | A supported observation's last completion is older than `F` | The observation task or RPC stalled, and retained peer values may be stale |
| `PrefixdReconciliationFailing` | `prefixd_reconciliation_consecutive_failures >= 3` and `prefixd_reconciliation_failure_span_seconds >= 60` | Repeated failed passes; expiry, withdrawals or repairs may be failing even when the speaker responds. The streak is kept across slow failing passes and reset only by a success in the same tenure; `PrefixdReconciliationStalled` independently reports a stalled completion |
| `PrefixdReconciliationMissing` | An active enforced controller has `prefixd_operational_active_seconds > F` and no completed reconciliation pass | No first pass after the active start; a missing completion is not a healthy pass |
| `PrefixdReconciliationStalled` | The last completed reconciliation pass is older than `F` | Passes stopped completing; liveness alone does not prove progress |

`F` is `prefixd_observation_freshness_seconds`, `max(120 s, 3 x configured
reconciliation interval)`. `prefixd_operational_active_seconds` is active-only
monotonic seconds since the current active fence epoch began; it resets on
takeover or restart and is absent on standby. Missing first-sample rules wait
until it exceeds 60 seconds for the database sample or `F` for speaker
observation and reconciliation. Failure rules require only the consecutive
count and span: at least 2 speaker observation errors or 3 failed reconciliation
passes, spanning at least 60 seconds. They do not require a fresh completion
within `F`. Within one active tenure, only a supported successful observation,
including an empty peer list or idle peers, resets the observation streak, and
only a completed successful pass resets the pass streak; slow failures keep
accumulating instead of going quiet between completions. The stalled rules are
independent: a supported observation or reconciliation pass whose last
completion is older than `F` fires its stalled rule even while a failing streak
continues, so failing and stalled can both fire. Fence loss or regain and
restart start a new tenure and reset the streak and span. Unsupported speaker
observation is inapplicable: it reports
`prefixd_speaker_observation_supported == 0`, emits
`prefixd_speaker_observation_last_completed_timestamp_seconds` on a completed
unsupported attempt, and has no failure-streak or failure-span gauges.
The speaker missing, failure and stalled rules stay quiet for it.

Withdrawal and stream gauges are sparse: they are absent on standby and before
the first sample or observation, so a missing series is unknown and never
zero. On an active controller, `prefixd_withdrawal_sample_success` is reported
from the first sample, and `prefixd_withdrawals_pending` and
`prefixd_withdrawal_last_success_timestamp_seconds` from the first successful
sample. `prefixd_withdrawal_oldest_age_seconds` is withheld until a successful
sample that began after the first completed reconciliation pass of the current
active tenure; later passes do not reset this gate. This prevents a sample
taken before the pass, including one held in the same scrape as the first
completion when scrapes are 60 seconds apart, from triggering
`PrefixdWithdrawalsOverdue` on a backlog the pass emptied. Once reported,
withdrawal gauges (`prefixd_withdrawals_pending`,
`prefixd_withdrawal_oldest_age_seconds` and
`prefixd_withdrawal_last_success_timestamp_seconds`) keep last-good values when
a database sample errors, while `prefixd_withdrawal_sample_success` becomes
`0`. There is no separate overdue count gauge: the oldest pending age at or
above 120 seconds is the overdue condition. The observer samples every 15
seconds while active, uses an idle database connection if one is available;
otherwise, with spare pool capacity, it opens one within 500 ms and never
takes the last slot or queues behind mitigation work, with the whole sample
bounded by 3 seconds.

Pending ages are computed by PostgreSQL as its `now()` minus the
controller-stamped request time. Any pending request dated after the database
sample time logs a rate-limited warning (at most once per 5 minutes in an
active tenure) and clamps the oldest age to zero instead of exporting a future
age. Timestamps such as `prefixd_withdrawal_last_success_timestamp_seconds`
use the controller's wall clock, and freshness comparisons use Prometheus's
`time()`. Keep controller hosts, the PostgreSQL server and Prometheus hosts
synchronized, for example with NTP. A skew of about a minute is enough to
matter because the freshness window is 60 seconds: a controller clock behind
Prometheus makes a fresh success look stale, suppressing overdue and firing
stale early, while a controller ahead of Prometheus keeps stale data looking
fresh, delaying stale while overdue can still fire from it. Prometheus clock
offset shifts every `time()` freshness check the same way, including the
observation and reconciliation `F` comparisons, and replicas with different
offsets can disagree. Database or controller clock offset shifts oldest
pending age and the 120-second threshold in either direction; it can also
clamp ages to zero and trigger the future-request warning.

`PrefixdWithdrawalsOverdue` therefore requires a last successful sample within
60 seconds and a completed pass before the oldest age is published; stale
samples raise `PrefixdWithdrawalSampleStale` instead. The rule does not require
`prefixd_withdrawal_sample_success == 1`, so alternating success and failure
cannot hide an overdue backlog while the last successful sample is still fresh;
once the last success is over 60 seconds old, the stale rule takes over.
Timestamps are wall-clock epoch seconds. The Withdrawal Backlog and Withdrawal
Ages panels show retained counts and oldest pending age only while fresh, plus
sample success and the growing age since last success.

Quota samples publish `prefixd_quota_usage` and `prefixd_quota_limit` with
`quota_type` (`pop`, `global`, `blackhole_pop`, `blackhole_global`) and `pop`
(configured POP, empty for global quotas), plus `prefixd_quota_read_ok` and
`prefixd_quota_last_success_timestamp_seconds`. They come from one bounded
read-only database transaction every 15 seconds, concurrently with the
withdrawal and automation samples and without taking the lifecycle lock.
Usage shares admission's predicates, including return-leg pair weighting for
scrubber diversions and separate blackhole budgets. The usage and limit series
are absent before the first successful read and on standby; a failed read sets
`prefixd_quota_read_ok` to `0` and retains the last-good usage and timestamp.
The limit is the configured value at scrape time. A limit of `0` refuses every admission for that quota;
`PrefixdQuotaNearLimit` ignores zero limits by design, because there is no
headroom to warn about, and requires a fresh successful read, while
`PrefixdQuotaRefused` uses the existing refusal counter, whose bounded quota,
match-kind and action combinations are exported at zero from startup.
`PrefixdBGPDown` requires a supported, fresh, error-free observation on an
active enforced controller, but no active mitigations: a down session matters
even when no rule is currently installed.

Session samples carry `backend` and `peer`. A successful complete observation
removes deleted peers. The dashboard uses an instant query to avoid showing
their historical state. Failed, stalled or unsupported reads retain the last
complete samples, so peer values can be stale; a retained `UP` is not proof of
a fresh observation. The BGP Sessions panel shows a peer sample only after a
supported observation completed successfully within `F` (fresh completion and
zero failure streak) on the active controller. The Speaker Observation panels
and speaker observation alerts show supported state, completion age, failure
streak and failure span; the streak and span stay visible between slow
failures. The dashboard also shows
`prefixd_speaker_capability{backend,capability}`. Backend support is separate
from health: lease support does not mean a lease is configured or live.
See [speaker series](../reference/api.md#speaker-series).

Speaker observation publishes `prefixd_speaker_observation_supported`,
`prefixd_speaker_observation_last_completed_timestamp_seconds`,
`prefixd_speaker_observation_consecutive_failures` and
`prefixd_speaker_observation_failure_span_seconds` (last observation time minus
the streak start). Reconciliation publishes the same stream gauges with the
`prefixd_reconciliation_` prefix. Neither stream exports a last-success
timestamp: with a zero failure streak the latest completion was successful, so
BGP session panels and examples gate on a fresh `last_completed` time and a
zero streak.

#### Expected targets

`PrefixdDown` only sees targets Prometheus still discovers, because a target
removed from discovery emits no `up=0` sample. Define one expected-target
recording rule per deployment/POP/speaker target and load it with the alert
rules:

```yaml
groups:
  - name: prefixd-expected-targets
    rules:
      - record: prefixd_expected_controller
        expr: vector(1)
        labels:
          job: prefixd
          fence_domain: pop-a
```

The `job` and `fence_domain` labels must match the target's static scrape
labels. Add one entry per expected domain. `PrefixdTargetMissing` fires after 2
minutes when an expected domain has no `up{job="prefixd"}` series. An existing
target with a failed scrape still has an `up` series and is covered by
`PrefixdDown`, not this rule. Removing a domain from service requires removing
its expected entry too. This scrape-presence check applies to expected targets
in every mode, including dry run; it is not gated by
`prefixd_operational_monitoring_enabled`.

The operational rules do not inhibit the urgent `PrefixdLeasedMitigationsAtRisk`
alert. Route it independently so a controller, database or observation fault
cannot suppress a separate lease-expiry risk.

The dashboard hides stale values instead of showing retained samples as
current where freshness changes their meaning. Current-value stat panels use
instant queries, so a lost fence or retired series disappears instead of
holding its last historical value; HTTP Request Rate is a 5-minute rate
evaluated at that instant. BGP Sessions queries only supported successful peer
observations on the active controller: zero consecutive failures and a fresh
completion within `F`. Withdrawal Backlog shows the pending count only while
`sample_success == 1` and the last success is no more than 60 seconds old, and
always shows the sample success flag; Withdrawal Ages shows the oldest pending
age only after a successful sample begun after the first completed pass in
this active tenure and under the same fresh-sample gate, plus the age since
last success, which keeps growing after a failed or stalled sample. Fence by
Domain stays `1` while draining; Controller Draining shows the shutdown drain
and Operational Monitoring shows `0`. Speaker and reconciliation panels keep
their failure span and failure streak visible for the active controller across
slow failures, reset only by a successful completion in the same tenure; their
last completed age grows past `F` so staleness stays visible. Ages use seconds
and counts use unitless short values.

### Delivery alerts

The `prefixd-alerting` group reports failed and dropped webhook deliveries:

| Alert | Fires when | Why it matters |
| --- | --- | --- |
| `PrefixdAlertDeliveryFailed` | `increase(prefixd_alerts_sent_total{job="prefixd",status="error"}[5m]) > 0` | A destination failed an alert delivery in the last 5 minutes; check its configuration, network and provider response. Other destinations and mitigation handling are not delayed |
| `PrefixdAlertDeliveryDropped` | `increase(prefixd_alerts_dropped_total{job="prefixd"}[5m]) > 0` | A destination's queue was full in the last 5 minutes; check delivery latency and the destination. Other destinations and mitigation handling are not delayed |

The `status="error"` series is seeded at zero per destination type so the first
failure fires. These rules do not require an active controller, so a failure
recorded just before the controller lost the fence still alerts. A standby
refuses `POST /v1/config/alerting/test` with `503` and sends no test delivery;
normal standby sends nothing and has no increase.

### Export alerts

The `prefixd-blackhole-export` group has two rules for rustbgpd deployments:

| Alert | Fires when | Why it matters |
| --- | --- | --- |
| `PrefixdBlackholeNotExported` | For 5 minutes, every trailing 2-minute window contains a positive `prefixd_blackhole_unexported{reason}` sample in the same `fence_domain` | The count is the peak in the last 2 minutes per `(job, fence_domain, reason)`, not the current count, and carries no `instance` label. A failover inside one `fence_domain` keeps the five-minute hold. `export_policy` means a speaker filter denied export. `selection_deferred` means a restart selection hold, not expected for prefixd blackholes on rustbgpd v0.81.0 or later. Downstream router filters do not appear here. |
| `PrefixdBlackholeExportUnknown` | `prefixd_blackhole_export_read_errors` stays above zero on the active controller for 1 minute | A read failed or the candidate set is unknown. |

Route both warnings together. With 30-second reconciliation and the shipped
15-second scrape and evaluation intervals, one failed pass neither fires the
unknown warning nor resets the five-minute timer, and failover inside one
`fence_domain` keeps the five-minute hold. If reads keep failing, the
unknown warning fires before an existing no-export warning clears. A partial
pass can fire both for different blackholes.

On recovery, the unknown warning clears at the first evaluation that sees
zero errors. The other clears at the first evaluation 2 minutes after the
last positive sample, even if export recovered sooner or the active controller
stepped down to standby. Brief recoveries can
also count toward the five minutes. Check `retained` on
each entry under `speaker.blackhole_exports` in health detail. Neither alert
establishes enforcement:
a committed route is in a peer's Adj-RIB-Out, which does not prove the router
installed or enforces it. See
[export evidence](../reference/speaker-backends.md#export-evidence).

### Paused automation alert

The `prefixd-automation` group reports a forgotten
[pause of automatic mitigations](../reference/api.md#automation-pause):

| Alert | Fires when | Why it matters |
| --- | --- | --- |
| `PrefixdAutomationPaused` | `prefixd_automation_paused{pop}` is `1` for 30 minutes. The newest sample per POP in the past 10 minutes counts; an older controller's `1` cannot outvote a newer `0`. When two series share the newest time, any `1` keeps the alert | Detector bans are recorded and not acted on, and a pause never ends by itself |

A pause also stops new dry-run simulations, so the alert fires in dry-run mode
too. A restart, a failover or a few failed reads do not
restart the 30 minutes. The gauge is absent on standby and after a failed read:
no series is unknown, never "not paused". A resume ends the hold even when its
only `0` arrives and goes stale between rule evaluations. When the state stays
unreadable for 10 minutes, the alert ends although the pause can still be in
force; the database and availability alerts cover that case. See
[automatic mitigations are paused](troubleshooting.md#automatic-mitigations-are-paused).

### Replacement conflict alert

The `prefixd-blackhole-conflicts` group reports unleased blackhole adds, from
admissions and reconciliation repairs, that replaced a different local route
at the prefix:

| Alert | Fires when | Why it matters |
| --- | --- | --- |
| `PrefixdBlackholeReplaced` | `increase(prefixd_blackhole_replaced_total{pop}[1h])` is above zero | An unleased add from an admission or reconciliation repair replaced a different local route at the prefix; another writer may be using this speaker |

This is historical local-replacement evidence from the last hour, not proof
that a conflict remains active or that a router enforced the route. prefixd
exports the configured POP's series at zero from startup, so the first
replacement fires the alert. It clears about an hour after the last
replacement. The counter is local to the process: a restart resets it to zero
without firing or clearing a replacement still inside the window. A
replacement before Prometheus first scrapes the process is not alerted.
Inspect the error log and `announce` audit entries for the affected prefix,
check the speaker's current routes and other writers, and use normal
Alertmanager triage. Leased adds, created or unchanged outcomes and failed
adds do not increment the counter.

### Example rules

More example Prometheus alerting rules:

```yaml
groups:
  - name: prefixd
    rules:
      - alert: PrefixdHighMitigations
        expr: sum by (job, fence_domain) (prefixd_mitigations_active) > 100
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "High mitigation count"
          description: "{{ $value }} active mitigations for 5+ minutes"

      - alert: PrefixdHighErrorRate
        expr: sum(rate(prefixd_http_requests_total{status_class="5xx"}[5m])) > 1
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "High HTTP error rate"
          description: "{{ $value }} 5xx errors per second"

      - alert: PrefixdGuardrailRejections
        expr: sum(rate(prefixd_guardrail_rejections_total[5m])) > 0.1
        for: 5m
        labels:
          severity: info
        annotations:
          summary: "Guardrail rejections detected"
          description: "Policy violations being blocked"
```

## Customization

Dashboards use a `${datasource}` variable for flexibility. To modify:

1. Edit the JSON file
2. Adjust panel queries, thresholds, or layout
3. Re-import to Grafana

## Metrics Reference

See the [metrics reference](../reference/api.md#metrics) for labels, capability
semantics and lifecycle counters, and [definitions](../../src/observability/metrics.rs)
for the full list.
