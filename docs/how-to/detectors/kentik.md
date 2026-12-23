# Kentik Custom Webhook Recipe

This recipe connects a Kentik **Custom Webhook** notification channel to prefixd's
[generic webhook adapter](generic-webhook.md) for one incoming victim host, ban only,
starting in dry-run. It maps an active alarm to a ban and filters cleared alarms.

**Cleared alarms answer HTTP 400 by design.** The template omits cleared alarms and
`root_path` accepts only `IsActive: true`, so a cleared alarm selects no event, stores
nothing, and gets `400 validation_failed` (`no events extracted from payload`). Kentik's
[Notification Channels](https://kb.kentik.com/docs/notification-channel) page documents
manual enable/disable only and does not say whether repeated `400` responses disable or
delay a channel; because that is undocumented, both guards are kept.

**Scope:** one victim host (IPv4 /32 or IPv6 /128) in one alert policy keyed only by
**Destination IP/CIDR**; ban only. It does not cover prefixes or subnets, source-keyed
or outgoing policies, event-end messages, or unbans. Kentik's alarm payload has no
direction field; the policy's destination-IP key is what scopes an alarm to traffic
toward that victim. The payload also has no port or decoder array, so the adapter maps
vector `unknown` and the shipped `unknown_conservative` playbook applies.

**Fixture-qualified:** tested against a render of the template below using Kentik's
published alarm fixture, not against a running Kentik system; Kentik-side delivery and
timing were not exercised. Kentik's custom webhook body is operator-defined; this page
supplies that template. Documentation read 2026-12-22 and re-checked 2026-12-23:

- [Notification Channels](https://kb.kentik.com/docs/notification-channel): **Custom
  Webhook** settings (URL, Custom Headers with `Authorization`, Custom Template, Uglify
  JSON) and the published JSON Sample Alert JSON. The older **JSON** channel has only
  URL-level guidance (IP, `User-Agent:KentikAlerting` or query argument), so this recipe
  uses Custom Webhook with a fixed `Authorization: Bearer` header. There is no Kentik
  request signature.
- [Alerting Page](https://kb.kentik.com/docs/alerting-page): alert states are Active and
  Cleared.
- [Flow Policy Settings](https://kb.kentik.com/docs/flow-policy-settings): policy
  dimensions, Bits/s and Packets/s metrics, and notification channels.
- [Metrics & Dimensions](https://kb.kentik.com/docs/metrics-dimensions) and [General
  Metrics](https://kb.kentik.com/docs/general-metrics): destination IP dimension and
  bits/packets per second.
- [Custom Notification Templates](https://github.com/kentik/custom-notification-templates):
  [templating reference](https://github.com/kentik/custom-notification-templates/blob/main/docs/TEMPLATING_REFERENCE.md),
  [event details reference](https://github.com/kentik/custom-notification-templates/blob/main/docs/EVENT_VIEW_MODEL_DETAILS_REFERENCE.md),
  and the [published alarm fixture](https://github.com/kentik/custom-notification-templates/blob/main/pkg/render/fixtures/alarm.json).
  The context has `IsActive`, `IsAlarm`, `Events`, and details `AlarmID`, `IP_dst`, `bits`
  and `packets`; it has no direction field.

## 1. Start in dry-run

Set `mode: dry-run` in the controller's `prefixd.yaml` and restart it; reloading
`correlation.yaml` does not change the mode. Export `PREFIXD_API` (here
`https://prefixd.example.com`) and an Admin `PREFIXD_TOKEN` for token creation
and preview. Confirm:

```bash
prefixdctl status | grep '^Mode:'
```

It must say `Mode: dry-run`. Stop if it says `enforced` or `unavailable`, and follow the
[dry-run rollout](../../cookbook/dry-run-rollout.md), including its warning that an
existing enforced deployment with active rules must clear them first.

## 2. Create the Kentik channel

In Kentik, add a **Custom Webhook** channel under Settings » Notifications, and assign it
only to the one alert policy for the victim host. Configure that policy with only the
**Destination IP/CIDR** dimension (IPv4 /32, IPv6 /128) and with **Bits/s** and
**Packets/s** among its metrics. Do not assign this channel to source-keyed or other
policies.

| Setting | Value |
|---|---|
| URL | `https://prefixd.example.com/v1/signals/webhook/kentik` |
| Custom Headers | `Authorization: Bearer <token>` (the prefixd ingest token bound to `kentik`) |
| Custom Template | The Go template below |
| Uglify JSON | Optional |

```go-template
{
  "Events": [
    {{- $emitted := false -}}
    {{- range $event := .Events -}}
      {{- if and $event.IsAlarm $event.IsActive ($event.Details.Has "AlarmID") ($event.Details.Has "IP_dst") ($event.Details.Has "bits") ($event.Details.Has "packets") -}}
        {{- if $emitted }},{{ end -}}
        {{- $emitted = true -}}
        {
          "AlarmID": "{{ $event.Details.GetValue "AlarmID" }}",
          "IsActive": {{ $event.IsActive }},
          "Dimensions": {{ ($event.Details.WithTag "dimension").ToMap | j }},
          "Metrics": {{ ($event.Details.WithTag "metric").ToMap | j }},
          "confidence": 0.8
        }
      {{- end -}}
    {{- end -}}
  ]
}
```

The template emits only active alarm events with the required fields; it omits cleared
and non-alarm events, so an all-cleared delivery has an empty `Events` array. The
emitted-comma flag keeps that array valid JSON when an earlier event is skipped.
`confidence` is a fixed value you choose, not `AlarmSeverity`: severity labels are not
confidence. The adapter config also reads `$.confidence`; set the value here to the
confidence you want and keep the correlation threshold aligned.

The page template emits no `vector`, so every alarm uses `default_vector: unknown`.
`AlarmPolicyName` and `AlarmSeverity` are not vectors or confidence; the published
fixture's `UDP Fragments Attack` name is not proof of amplification or a port. To set a
vector, add `"vector": "<label>"` to the template for a policy whose meaning you
control; the adapter maps these labels:

| Template/field value | prefixd vector | Notes |
|---|---|---|
| `UDP_FLOOD` | `udp_flood` | plain UDP rate alarm |
| `SYN_FLOOD` | `syn_flood` | SYN-flood policy only |
| `ACK_FLOOD` | `ack_flood` | ACK-flood policy only |
| `ICMP_FLOOD` | `icmp_flood` | ICMP-flood policy only |
| unmapped [prefixd vector name](generic-webhook.md#vector-normalization), e.g. `icmp_flood` | unchanged | `vector_map` is not an allowlist |
| missing or unrecognized label, e.g. `UDP Fragments Attack` | `unknown` | `default_vector` |

## 3. Add the prefixd adapter

Mint an ingest token bound to `kentik` and store it where Kentik can read it as the
Custom Header value. A token bound to another source is refused.

```bash
(set -C; umask 077; prefixdctl tokens create --name kentik-webhook --scope ingest --source kentik > kentik.token)
```

Merge `sources.kentik` and `webhook_adapters` into the live `correlation.yaml`; the block
is a complete minimal file for a lab. Do not wrap it in `correlation:` or overwrite other
sources and adapters. In Compose the live file is `/etc/prefixd/correlation.yaml` in the
`prefixd-config` volume; apply changes through **Settings → Detectors → Configuration**,
`PUT /v1/config/correlation` with the complete JSON configuration and the `revision` from a
fresh `GET`, or `POST
/v1/config/reload` after editing the volume. See [generic webhook configuration](../../reference/configuration.md#generic-webhook-adapters).

<!-- kentik-adapter-config -->
```yaml
enabled: true
min_sources: 1
confidence_threshold: 0.5
sources:
  kentik:
    weight: 1.0
    type: detector
webhook_adapters:
  - name: kentik
    description: "Kentik Custom Webhook alarms"
    enabled: true
    auth:
      type: bearer
    root_path: '$.Events[?@.IsActive == true]'
    fields:
      victim_ip: "$.Dimensions.IP_dst"
      vector: "$.vector"
      bps: "$.Metrics.bits"
      pps: "$.Metrics.packets"
      source_id: "$.AlarmID"
      confidence: "$.confidence"
    default_vector: unknown
    vector_map:
      UDP_FLOOD: udp_flood
      SYN_FLOOD: syn_flood
      ACK_FLOOD: ack_flood
      ICMP_FLOOD: icmp_flood
    source_id_prefix: "kentik-"
```
<!-- /kentik-adapter-config -->

`root_path` selects only events with `IsActive: true`; the field paths are relative to
that event. It is a second guard after the template. A cleared delivery produces no
events: HTTP 400 `code: "validation_failed"`, `error: "invalid request: no events
extracted from payload"`, storing nothing. An event without `IP_dst` (for example a source-keyed alarm)
is missing the required victim field. A CIDR in `IP_dst` fails victim parsing. The
mapped event ID is `kentik-<AlarmID>`, so a repeated active alarm is a duplicate, and a
new alarm ID for the same victim and vector extends the existing rule.

No `action` field is mapped, so every selected event is a **ban**. Do not add an unban
action or map a clear into this endpoint. A cleared alarm is an end signal, but a
generic webhook `unban` selects this source's rules for the victim by vector, not
alarm. `unknown` selects all vectors and either UDP vector selects both UDP types.
A delayed clear could remove a newer rule. The recipe therefore
filters clears and sends no unban. Rules end by TTL when updates stop; if the channel
stops delivering without an end, the last rule expires at its playbook TTL and prefixd
shows no open attack because `reports_end` is left out. Use the
[dry-run rollout](../../cookbook/dry-run-rollout.md) or a manual prefixd withdrawal to
remove a rehearsal rule early. Kentik's docs do not document a periodic repeat
notification, so size the playbook TTL for the alarm duration; a later notification with
a new alarm ID can extend the rule.

The KB does not document whether Kentik retries a failed Custom Webhook delivery or how
it treats repeated `400` responses. Inspect `failed` and `results[].code` even
on HTTP 200. Only retryable items such as `storage_unavailable` or
`ban_admission_changed` make a batch HTTP 503. Item-level client errors and `internal_error`
are final. Without results, retry transport failures, `408`, `429` (wait
`retry_after_seconds`) and `502`/`503`/`504`, not other `4xx` responses.
Follow [webhook retry rules](generic-webhook.md#delivery-and-retries) with
the same active `AlarmID`. `attack_already_ended` is a success without a rule.
Use a fresh `AlarmID` per attack.

**Attach the channel only to a policy for incoming traffic.** The payload has no
direction, so prefixd can't tell an outgoing alarm from an incoming one. An alarm
without `IP_dst` stores nothing, but an outgoing alarm whose `IP_dst` is in your
inventory can create a rule for that address.

## Detector liveness

This recipe is a ban-only alarm receiver, not a periodic sender. Kentik documents
notification channels as settings that "determine 'how' and 'to whom' notifications will
be sent, but not 'when' or 'why'", with alert policies triggering notifications when a
threshold activates; the channel Preview tab has a manual **Test** button. The KB does
not document a scheduled Custom Webhook or a heartbeat notification. See [Notification
Channels](https://kb.kentik.com/docs/notification-channel), [Alert
Policies](https://kb.kentik.com/docs/alert-policies), and [Flow Policy
Settings](https://kb.kentik.com/docs/flow-policy-settings). An alarm or test delivery is
not proof that Kentik is running or receiving flow data, and does not refresh a watch:
[attack reports never refresh a heartbeat watch](../../reference/api.md#detector-heartbeat).

To watch Kentik liveness, a separate scheduler must check actual Kentik service or flow
evidence and send `POST /v1/detectors/heartbeat` with an ingest token bound to the
watched source, using the body in [Detector heartbeat](../../reference/api.md#detector-heartbeat)
and the watch settings in [Detector
heartbeats](../../reference/configuration.md#detector-heartbeats). A cron POST on its
own proves only that cron runs. Kentik alarm payloads carry no counter age, so leave
`heartbeat_traffic` off. When no independent check of Kentik exists, leave the heartbeat
watch off and use Kentik's own alerting and monitoring.

## 4. Preview and send the sample

Use an Operator or Admin token for preview. Preview takes a normalized event and does
not read the adapter mapping; check inventory and policy first:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
curl -K - --fail-with-body "https://prefixd.example.com/v1/events/preview" \
  -H 'Content-Type: application/json' \
  --data '{"event":{"source":"kentik","victim_ip":"203.0.113.10","vector":"unknown","bps":58555,"pps":11,"confidence":0.8},"policy":{"kind":"loaded"}}'
```

Expect `policy.status: "selected"`, `unknown_conservative` in `policy.attempts`, and a
rule with `action_type: "police"`, `rate_bps: 1000000`, `ttl_seconds: 60`,
`check: "passed"`. Preview checks policy and current guardrails only; ingest checks again.

Save this render of the template using the published alarm fixture (with the sample
inventory address `203.0.113.10` in place of its published address) as `kentik-alarm.json`:

```json
{
  "Events": [
    {
      "AlarmID": "0190db1d-5d37-70a8-95bd-4092c918ecbe",
      "IsActive": true,
      "Dimensions": {"IP_dst": "203.0.113.10", "i_device_id": 1234},
      "Metrics": {"bits": 58555.9140625, "packets": 11.200035095214844, "unique_src_ip": 1},
      "confidence": 0.8
    }
  ]
}
```

Send it with the Kentik ingest token in a separate variable, so the operator token
used by `prefixdctl` stays intact; the token is passed to curl through a config file so
it stays off the command line:

```bash
KENTIK_TOKEN="$(cat kentik.token)"
printf 'header = "Authorization: Bearer %s"\n' "$KENTIK_TOKEN" |
curl -K - -X POST "https://prefixd.example.com/v1/signals/webhook/kentik" \
  -H 'Content-Type: application/json' --data-binary @kentik-alarm.json
```

In dry-run, expect HTTP 200, `processed: 1`, `failed: 0`, `results[0].status: "accepted"`
and a `mitigation_id`. The event has source `kentik`, external event ID
`kentik-0190db1d-5d37-70a8-95bd-4092c918ecbe`, victim `203.0.113.10`, vector `unknown`,
`bps: 58555` (fractional bits floor), `pps: 11`, confidence `0.8`, action `ban`, and
`raw_details` set to the selected event object. The rule is simulated police at 1 Mbit/s
for 60 seconds (`unknown_conservative`). Check both records:

```bash
prefixdctl events list --source kentik --limit 5
prefixdctl mitigations list --status active
```

The event outcome is `dry_run`; the mitigation has `origin_mode: dry-run`. No speaker
call or router rule is made; the dashboard shows the same records.

## 5. Controls

- **Missing or wrong bearer token:** HTTP 401, storing nothing. A token bound to another
  source gives HTTP 403 `code: "source_not_bound"`, storing nothing.
- **Source-keyed or missing victim:** replace `Dimensions` with `{"IP_src":
  "203.0.113.10"}`; HTTP 200 `processed: 0`, `failed: 1`, `code: "validation_failed"`,
  `error: "required field 'victim_ip' missing from payload"`, storing nothing.
- **Cleared alarm:** set `IsActive: false`; the template omits it and `root_path`
  selects nothing, so HTTP 400 `code: "validation_failed"`, `error: "invalid request:
  no events extracted from payload"`, storing nothing. Keep both guards. The recipe
  sends no unban, so leave
  [`reports_end`](../../reference/configuration.md#open-attacks) out for this source.
- **Subnet:** set `IP_dst` to `203.0.113.0/24`; HTTP 200 `processed: 0`, `failed: 1`,
  per-event `code: "validation_failed"`, `error: "invalid IP address in victim_ip"`,
  storing nothing.

## Before leaving dry-run

- Confirm the channel is assigned only to the one destination-IP host policy, with
  Bits/s and Packets/s metrics, and no source-keyed policy uses it.
- Set `confidence` in the template to your chosen value (not severity) and keep
  `confidence_threshold` aligned; add corroboration if you need it.
- Review the matched playbook, host-wide police rate, TTL and policy omissions in the
  preview and dashboard. The published payload has no ports or protocol decoder fields,
  so the template maps no vector unless you add a controlled label; it cannot narrow by
  port.
- Clear rehearsal mitigations and follow the [dry-run rollout](../../cookbook/dry-run-rollout.md)
  before switching to enforced mode; Kentik-side delivery remains untested here.

Schema: [generic webhook adapters](../../reference/configuration.md#generic-webhook-adapters) · [Generic Webhook Adapter](generic-webhook.md).
