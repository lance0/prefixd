# Grafana Alerting Webhook

Connect Grafana Alerting's default webhook contact point (`version: "1"`) to
`POST /v1/signals/alertmanager`.

Start in `mode: dry-run` until a firing and recovery test creates and withdraws
a rule for one test victim.

## 1. Create an ingest token

Create a token bound to `source: alertmanager` and the target POP:

```bash
(set -C; umask 077; prefixdctl tokens create \
  --name grafana-attacks --scope ingest \
  --source alertmanager --pop pop-a \
  > grafana-attacks.token)
```

Use one token per POP. Omit `--pop` only when one Grafana contact point must
target more than one POP.

## 2. Configure the webhook contact point

In Grafana (**Alerting → Contact points → Add contact point**), choose
**Webhook** and set:

- **URL**: `https://prefixd.example.com/v1/signals/alertmanager`
- **HTTP Method**: `POST`
- **Authorization Scheme**: `Bearer`
- **Authorization Credentials**: the token from Step 1
- **Disable resolved message**: **off** (resolved webhooks withdraw rules)
- **Max alerts**: **`0`** (unlimited; a nonzero cap truncates grouped batches
  and can drop firing or resolved alerts)

Do not rely on Grafana's **Test** button. prefixd returns HTTP `200` for alerts
it ignores (such as a test alert missing `victim_ip` and `vector`), so the test
button reports success even when prefixd created no event or rule.

## 3. Add a notification policy with a matcher

In **Alerting → Notification policies**, add a child policy before the default
catch-all route so non-attack alerts never reach prefixd:

- **Matching labels**: `prefixd_attack = true`
- **Contact point**: the prefixd webhook from Step 2
- **Continue matching subsequent sibling nodes**: **off** (turn on only if
  another contact point should also receive attack alerts)
- **Group by**: `victim_ip`, `vector`
- **Group wait**: `1s`
- **Group interval**: `15s`

Grouping by `victim_ip` and `vector` with short timers stops Grafana's defaults
(30 seconds and 5 minutes) from delaying another victim's alert.

## 4. Write the alert query and rule labels

Write each attack query so it **always returns a numeric value for every
watched victim when there is no attack**. Put the attack threshold in Grafana's
alert condition, not in the query itself.

Do **not** filter the query with a threshold such as `rate(...) > 100000000`.
When an attack ends, a filtered query returns no series at all. Under **Keep
Last State** (Step 5), Grafana treats an empty result as No Data and keeps the
alert firing, so no resolve ever arrives and prefixd renews the rule until its
open-attack age limit (1 hour for discard, 6 hours for police by default).

Set these labels on every attack rule:

- `prefixd_attack: "true"` (matches the Step 3 notification policy)
- `victim_ip`: target IP address (for example `203.0.113.10`, or templated from
  the query's victim label)
- `vector`: prefixd attack vector (`udp_flood`, `syn_flood`, `ack_flood`,
  `icmp_flood`, `udp_amplification` or `unknown`)
- `severity` (optional): `critical` (0.9), `warning` (0.7) or `info` (0.5)

Optional integer annotations: `bps`, `pps` and comma-separated `top_src_ports`
for `udp_amplification`.

## 5. Set no-data and execution-error state to Keep Last State

In the rule's **Configure no data and error handling** section, set **both**
fields to **Keep Last State** (`KeepLast` in provisioning YAML and API
payloads):

- **Alert state if no data or all values are null**: `KeepLast`
- **Alert state if execution error or timeout**: `KeepLast`

Do not use **Alerting**: during an outage Grafana would then raise an alert for
every watched address. prefixd ignores those alerts (reason `Error` or
`NoData`), so they open no attack. Do not leave the defaults (**No Data** /
**Error**) either: they can end the alert of a running attack. An attack that is
already open keeps its rule during the outage until Grafana reports the end or
the open-attack age limit is reached.

## 6. Enable `reports_end` for `alertmanager`

Check `correlation.yaml` on the controller and confirm `reports_end: true` is
set under `sources.alertmanager` (new installs include it; upgraded installs
may not):

```yaml
sources:
  alertmanager:
    weight: 0.8
    type: telemetry
    confidence_mapping: {}
    reports_end: true
```

Without `reports_end: true`, prefixd does not renew an active rule while the
attack continues and withdraws it when the playbook TTL (60 to 300 seconds in
the sample playbooks) expires. Reload configuration after editing
(`prefixdctl reload`).

## 7. Run a firing and recovery test

With prefixd in `mode: dry-run`:

1. Raise the metric for one test address (for example `203.0.113.10`) above the
   rule threshold and confirm the mitigation appears in
   `prefixdctl mitigations list --status active`.
2. Drop the metric back below the threshold so the query still returns a normal
   value for `203.0.113.10`.
3. Confirm the mitigation moves to `withdrawn`. If a matching playbook or
   `timers.unban_hold_seconds` sets a hold, a resolve answers `unban_deferred`
   and the rule stays until `unban_hold_until`; use a playbook without a hold
   for this test, or wait for the hold to end. Otherwise, if the rule stays
   active, check that the query returned a value rather than an empty result
   and that **Disable resolved message** is off.

## Limits and behavior

- **Grafana version and HA**: Use **Grafana 13.1 or later**, which preserves
  firing `startsAt` on resolved alerts by default (12.1–13.0 require the
  experimental `alertRuleUseFiredAtForStartsAt` toggle; 12.0 and older overwrite
  `startsAt` with the resolve time). When `startsAt` differs between firing and
  resolve (Grafana before 13.1 or a separate HA peer), an out-of-order resolve
  arriving before its firing cannot pair with it later, so the late firing opens
  a fresh rule until TTL or open-attack expiry. Keep Grafana instance clocks
  synchronized; a future `endsAt` counts as now. In a multi-instance Grafana HA
  deployment, each instance evaluates rules and tracks alert expiry
  independently, so a stale peer resolve whose `endsAt` falls after a newer
  firing's `startsAt` can withdraw that active rule.
- **Data-source outages**: Default `NoData`/`Error` settings resolve an active
  alert via stale-series or Alertmanager expiry without a failure marker,
  withdrawing the rule during an attack; `KeepLast` protects whole-query
  outages. If one victim's series disappears while others still report, Grafana
  resolves that instance as `MissingSeries` after **Missing series evaluations
  to resolve** (default 2), which prefixd treats as a normal end.
- **Paused and deleted rules**: Resolved alerts with `grafana_state_reason` of
  `Paused` or `RuleDeleted` withdraw active mitigations because no later resolve
  will follow.
- **Ignored alerts and state reasons**: On both version `"1"` and version `"4"`,
  prefixd ignores `DatasourceNoData` and `DatasourceError` alerts carrying
  `labels.rulename`, firing alerts with `annotations.grafana_state_reason` of
  exact `Error` or `NoData`, and resolved alerts with exact `Updated`, `Error`,
  `NoData`, `Error, KeepLast`, or `NoData, KeepLast` (HTTP `200`,
  `code: "validation_failed"`, no event or rule changed). Firing alerts with
  `Error, KeepLast` or `NoData, KeepLast` remain valid attacks; if an attack
  ends during a rule edit (`Updated`), the rule stays until TTL or open-attack
  expiry.
- **Multiple Grafana organizations**: Fingerprints include the rule UID, so two
  organizations sharing a POP collide only if they reuse identical rule UIDs and
  labels; add a distinct organization label if needed.
