# Alertmanager Watchdog Heartbeat

Alertmanager can send a fixed empty JSON object to prefixd's
[detector heartbeat](../../reference/api.md#detector-heartbeat) on each Watchdog
repeat. The recipe checks that Prometheus evaluates an always-firing rule and
Alertmanager delivers its notification to prefixd. It creates no attack events,
signal groups, rules or reports, and it does not exercise the attack adapter at
`/v1/signals/alertmanager`.

**Scope:** one Watchdog rule, one dedicated Alertmanager route and receiver, and
one watched source. Traffic monitoring stays off. The existing Alertmanager
attack receiver keeps its own route and token.

**Tested with Alertmanager 0.35.1 on 2026-12-23.** With a firing alert supplied
through the Alertmanager API, a TLS receiver checked the bearer header and
`application/json` and forwarded the heartbeat to prefixd. Two deliveries
30 seconds apart carried exactly `{}\n` (three bytes). Both returned `204`.
Removing `payload` sent the [standard v4 envelope](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L2023-L2052)
and got `400`. Resolving Watchdog let a 60-second test watch turn silent.
Firing again restored `current`. The test did not run Prometheus or an HA cluster.

[Alertmanager 0.32.0](https://github.com/prometheus/alertmanager/releases/tag/v0.32.0)
introduced [custom webhook payloads](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L1986-L2021).
The [webhook encoder](https://github.com/prometheus/alertmanager/blob/v0.35.1/notify/webhook/webhook.go#L159-L179)
replaces the entire envelope. On [0.31.0](https://github.com/prometheus/alertmanager/blob/v0.31.0/config/notifiers.go#L636-L654)
or older, upgrade or put a separate authenticated receiver on the Watchdog
route that checks for a firing Watchdog and posts `{}`. No translator ships
with prefixd.

## 1. Configure prefixd

The heartbeat route requires `http.auth.mode: credentials`. It refuses `none`,
`mtls` and other modes, and it accepts only an ingest token bound to a watched
source and POP.

Create a token bound to a dedicated source, separate from the `alertmanager`
source used by attack reports:

```bash
(set -C; umask 077; prefixdctl tokens create \
  --name alertmanager-watchdog --scope ingest \
  --source alertmanager-watchdog --pop pop-a \
  > alertmanager-watchdog.token)
```

Set `pop-a` to the controller POP the Alertmanager receiver targets. Omit
`--pop` only when the token must be accepted by more than one POP; otherwise
bind one token per site. Use a distinct source name and token for each watched
Alertmanager path. The grant is an ordinary ingest token, not heartbeat-only;
restrict the token file and revoke the token after exposure.

Install the token as `/etc/alertmanager/prefixd-watchdog.token`, mode `0400`,
owned by the Alertmanager service account. Add the source to the live
correlation settings, next to the sources that are already there. In the
dashboard, use **Settings → Detectors → Add detector → One that sends reports
itself**, enter the token's source name `alertmanager-watchdog` and set
**Longest gap (seconds)** to `90`. Or edit the `correlation.yaml` the controller reads and run
`prefixdctl reload` as Admin. In Compose that file is
`/etc/prefixd/correlation.yaml` in the `prefixd-config` volume, not
`configs/correlation.yaml` in the checkout:

```yaml
sources:
  alertmanager-watchdog:
    weight: 1.0
    type: telemetry
    heartbeat_interval_seconds: 90
```

Leave `heartbeat_traffic` unset. A Watchdog alert carries no flow counter, so a
traffic expectation would go stale while the liveness beat continues. An interval
of 90 s covers three 30 s repeat slots; the allowed range is 60 to 86400 seconds.
The existing `alertmanager` source and its settings remain unchanged.

The watch records receipts and reports `waiting`, `current` or `silent` in status,
doctor and detector views. On an enforced controller `silent` opens an
[operational incident](../alerting.md#when-a-detector-goes-silent); alert
destinations with `operations: true` receive it.
See [detector heartbeats](../../reference/configuration.md#detector-heartbeats)
for source configuration and [status and
doctor](../../reference/cli.md#detector-watches-in-status) for the display.

## 2. Add the Prometheus Watchdog rule

Save a rule file and add its path to `rule_files` in `prometheus.yml` (see
[Prometheus alerting rules](https://prometheus.io/docs/prometheus/latest/configuration/alerting_rules/)):

```yaml
groups:
  - name: prefixd-watchdog
    interval: 15s
    rules:
      - alert: Watchdog
        expr: vector(1)
        labels:
          severity: none
        annotations:
          summary: Alertmanager notification path check
          description: This alert always fires. Check Prometheus rule evaluation and Alertmanager delivery when it stops reaching the receiver.
```

`vector(1)` returns one sample with no input data, so the alert fires on every
evaluation. Omitting `for` fires it on the first evaluation. The 15 s rule group
interval keeps the first alert and later evaluations inside the 90 s watch gap.
Keep the `alertname` label `Watchdog`; the Alertmanager route matches it.

Kube-prometheus already ships this [Watchdog
rule](https://github.com/prometheus-operator/kube-prometheus/blob/54a465834112664de359c82a1c5d117a580dc97e/manifests/kubePrometheus-prometheusRule.yaml#L25-L37).
Route the existing rule instead of adding a second one. Reload Prometheus after
changing rule files.

## 3. Configure the Alertmanager route and receiver

Merge the first child route and the `prefixd-watchdog` receiver into the
existing tree. Keep the current default receiver and attack matchers. The
example assumes a dedicated Alertmanager where **every other alert** is
already an attack report with `victim_ip` and `vector` labels. Never make an
attack receiver the default on a general monitoring system.

```yaml
receivers:
  - name: prefixd-watchdog
    webhook_configs:
      - url: https://prefixd.example.com/v1/detectors/heartbeat
        send_resolved: false
        timeout: 2s
        payload: {}
        http_config:
          follow_redirects: false
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/prefixd-watchdog.token
          tls_config:
            ca_file: /etc/alertmanager/prefixd-ca.pem
            min_version: TLS12

  - name: prefixd-attacks
    webhook_configs:
      - url: https://prefixd.example.com/v1/signals/alertmanager
        send_resolved: true
        http_config:
          follow_redirects: false
          authorization:
            type: Bearer
            credentials_file: /etc/alertmanager/prefixd-attack.token
          tls_config:
            ca_file: /etc/alertmanager/prefixd-ca.pem
            min_version: TLS12

route:
  receiver: prefixd-attacks
  group_by: ['victim_ip', 'vector']
  group_wait: 1s
  group_interval: 15s
  routes:
    - receiver: prefixd-watchdog
      matchers:
        - 'alertname="Watchdog"'
      continue: false
      group_by: ['alertname']
      group_wait: 1s
      group_interval: 15s
      repeat_interval: 30s
```

- Place Watchdog first, before broader matchers. `continue: false` stops
  [route traversal](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L205-L212).
  Keep `send_resolved: false` only on this receiver. Attack reports still need
  their own token and `send_resolved: true` for `reports_end`.
- If another receiver already gets Watchdog, such as an external dead man's
  switch, set `continue: true` here and put its route directly after this one,
  with the same matcher and without `continue`. That route keeps the alert away
  from the attack receiver.
- Keep `follow_redirects: false` on both receivers. Alertmanager
  [follows redirects by default](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L938-L939).
  A redirected Watchdog could count as delivered without reaching prefixd, and
  a redirect to plain HTTP on the same host would expose the token.
- Use the empty mapping `payload: {}`. Alertmanager does not check the
  generated body against the prefixd schema. Unknown keys get `400`; bodies
  over 1024 bytes get `413`.
- Set `repeat_interval` to a multiple of `group_interval`. Alertmanager
  [checks repeats at group intervals](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L279-L334).
  Allow for scheduling and network delay when setting the watch gap.
- [File authorization](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L907-L916)
  adds the bearer header. Keep TLS verification on. Omit `ca_file` if the
  system already trusts the certificate issuer.

Validate the merged configuration with the matching `amtool` version before
reloading Alertmanager:

```bash
amtool check-config alertmanager.yml
```

The matcher uses the current UTF-8 matcher syntax. The additional check
`amtool check-config alertmanager.yml --enable-feature="utf8-strict-mode"` also
passes for the example. See [Alertmanager
verification](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L631-L686).

## 4. Verify delivery

Check `prefixdctl status` for `alertmanager-watchdog: current` and watch
the heartbeat age reset across two repeats. In a test environment, resolve
Watchdog and keep ordinary alerts firing: the watch should turn `silent`
after the maximum gap. Restore Watchdog and check for `current` again. On an
enforced controller the incident clears after 60 seconds of health, or two
reconciliation intervals if that is longer.

The gap starts at the last heartbeat, not when Prometheus stops. Alertmanager
keeps a firing alert until it expires, by default
[four minutes](https://github.com/prometheus/prometheus/blob/3633f9285bfd15eb22404b45e8875e5a92dae9fa/rules/alerting.go#L634-L640)
after Prometheus last sent it, and goes on sending heartbeats until then. A
stopped Prometheus therefore shows as `silent` after about five and a half
minutes with a gap of 90 seconds. A stopped Alertmanager shows after the gap.

[Alertmanager treats 2xx as success and retries 5xx](https://github.com/prometheus/alertmanager/blob/v0.35.1/notify/util.go#L237-L294).
For `401` or `403`, check the token, source, POP and watch. For `400`, `413`
or `415`, check the payload and media type. See [heartbeat responses](../../reference/api.md#detector-heartbeat).

## Limitations

A Watchdog receipt proves that the selected Alertmanager notification reached
this prefixd receiver. [High availability
clustering](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/high_availability.md)
deduplicates successful sends through the notification log and elects a sending
peer; duplicates can occur during partitions. The receipt therefore does not
prove every Alertmanager replica, every Prometheus server or any flow input.
Silences, inhibition rules and `mute_time_intervals` on Watchdog suppress the
notification and open a silence condition; leave Watchdog unsilenced and
uninhibited ([route mute
settings](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L336-L345),
[inhibition rules](https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md#L505-L565)).
Alertmanager `group_wait`, `group_interval`, HA peer waits and retries can delay
or repeat delivery, and `group_interval` cancels a slow notification pipeline. A
`204` from this route says only that the notification chain delivered a beat, not
that a ban adapter, speaker export or router enforcement works.

## Grafana Alerting Webhook Contact Point

`POST /v1/signals/alertmanager` also accepts Grafana Alerting's default webhook
contact point (`version: "1"`).

### Contact point and notification policy

- **URL**: `https://prefixd.example.com/v1/signals/alertmanager`
- **HTTP Method**: `POST`
- **Authorization Scheme / Credentials**: `Bearer` with an ingest token bound
  to `source: alertmanager` and the target POP (same token model as
  Alertmanager attack reports).
- **Disable resolved message**: leave **off** so resolved notifications withdraw
  mitigations when attacks end.
- **Max alerts**: set to **`0`** (unlimited). A nonzero cap truncates grouped
  batches and can drop firing or resolved alerts silently.
- **Notification policy grouping**: route attack alerts with
  `group_by: ['victim_ip', 'vector']` and short `group_wait` / `group_interval`
  (for example `1s` / `15s`) so unrelated victims do not wait behind Grafana's
  default 5-minute `group_interval`.

### Rule labels and multi-organization deployments

- Set `victim_ip` and `vector` labels on each attack alert rule, and optional
  `severity` (`critical`, `warning`, `info`) plus integer `bps`, `pps` or
  `top_src_ports` annotations.
- `/v1/signals/alertmanager` uses the single `alertmanager` source and Grafana
  does not include `orgId` in alert labels. If more than one Grafana
  organization targets the same POP, include a distinct organization label (for
  example `grafana_org`) on each rule so fingerprints never collide across
  organizations, or route each organization through a separate
  `/v1/signals/webhook/{name}` adapter.

### Required no-data and execution-error state (`KeepLast`)

Set **both** of these settings on every Grafana attack rule to **Keep Last
State** (`KeepLast` in provisioning YAML and API payloads):

- **Alert state if no data or all values are null** (`noDataState: KeepLast`)
- **Alert state if execution error or timeout** (`execErrState: KeepLast`)

With Grafana's default `NoData` and `Error` settings, a data source outage
emits `DatasourceNoData` or `DatasourceError` (which prefixd ignores in
version `"1"`, returning HTTP `200` with `validation_failed` so it never
creates a ban or retries forever) and also resolves the original firing alert —
either via stale-series expiry (`MissingSeries`, which also occurs on a real
recovery when a threshold-filtered query returns empty) or via Alertmanager
expiry with no failure marker. Either way, an active mitigation is withdrawn
while the attack may still continue. `KeepLast` keeps a firing rule alive
across a data source outage without opening false bans when idle. prefixd also
refuses to withdraw on a version `"1"` resolved alert carrying
`annotations.grafana_state_reason` of `NoData` or `Error` (sent when a rule
uses `OK`), but `KeepLast` is still required to prevent the default outage
resolution.
