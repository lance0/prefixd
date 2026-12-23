# Wanguard 9 Webhook Recipe

This recipe connects a Wanguard 9 **Webhook** Response action to prefixd's
[generic webhook adapter](generic-webhook.md) for one incoming victim host, ban only, starting in
dry-run. It covers no prefixes or subnets, no outgoing anomalies, no end-of-attack
messages and no unbans. The published JSON object sample has no port array or decoder
field, so that body maps vector `unknown` and the shipped `unknown_conservative` playbook
applies; the optional `Message as body` decoder mapping is under
[Vector normalization](#vector-normalization).

Wanguard does not retry a missed webhook: it times out after 30 seconds and logs an
HTTP status of 400 or higher as an ERROR event. Compare active anomalies with
prefixd rules after a missed delivery. Inspect `failed` and `results[].code`
even on HTTP 200. Only retryable items such as `storage_unavailable` or
`ban_admission_changed` make a batch HTTP 503. Item-level client errors and `internal_error`
are final. `attack_already_ended` succeeds without creating a rule.
If you relay deliveries, retry transport failures, `408`, `429` (wait
`retry_after_seconds`) and `502`/`503`/`504` without results, not other `4xx`
responses. Follow [webhook retry rules](generic-webhook.md#delivery-and-retries)
with the same anomaly ID. Use a fresh ID for each attack.

**Fixture-qualified:** tested with the page's configuration against the vendor's
published JSON object sample and locally expanded `Message as body` template,
not a running Wanguard system; Wanguard-side configuration and delivery were
not exercised. The vendor sample uses `192.0.2.10`; the fixture and examples
use the sample inventory address `203.0.113.10` (both are documentation
addresses).

## What Wanguard sends

Read from the vendor's latest documentation on 2026-12-22 and re-checked 2026-12-23:

- [Response actions and Webhook](https://docs.andrisoft.com/wanguard/latest/Configuration__Network__Policy__Response.html#webhook):
  the **Webhook** action under Configuration » Network & Policy » Response. Its **JSON object**
  body has top-level `event`, `time`, `message` and `anomaly`; `anomaly` carries the brief
  anomaly tokens in the sample below.
- With **Secret** set, the request carries `X-Wanguard-Signature: sha256=<hex>`, the
  HMAC-SHA256 of the raw body. Wanguard does not retry, times out after 30 seconds, does
  not follow redirects, and logs HTTP 400 or higher as an ERROR.
- **Periodic Execution** disabled runs once per anomaly; enabled runs every 5 seconds for
  Packet Sensor, Packet Filter, Sensor Cluster and Filter Cluster, or every 5–60 seconds
  for Flow Sensor depending on Granularity.
- [Attributes & Tokens](https://docs.andrisoft.com/wanguard/latest/Appendix_4__Conditional_Parameters__Dynamic_Parameters.html)
  defines `{direction}`, `{cidr}`, `{prefix}`, `{anomaly_id}`, peak
  `{anomaly_bps}`/`{anomaly_pps}`, latest `{latest_anomaly_bps}`/`{latest_anomaly_pps}`,
  `{duration}` and `{severity}`. `{severity}` is the ratio of peak abnormal traffic to the
  threshold, **not** confidence.
- [Custom Decoders](https://docs.andrisoft.com/wanguard/latest/Configuration__General_Settings__Custom_Decoders.html#built-in-decoders):
  the built-in decoder names such as `TCP+SYN`, `UDP`, `ICMP` and `TCP+ACK` used in
  [Vector normalization](#vector-normalization).
- The sample's `time` is Unix seconds; prefixd expects RFC 3339 `timestamp`, so it is unmapped and receipt time is used.

## Detector liveness

This recipe is a ban-only anomaly receiver, not a periodic sender. The Webhook action
is a Response action, not a scheduled task; this recipe adds it to **When an anomaly is
detected…** and leaves the expiry panel empty. **Periodic Execution** repeats an action
every 5 seconds for Packet Sensor, Packet Filter, Sensor Cluster and Filter Cluster, or
every 5–60 seconds for Flow Sensor, only while an anomaly is active. **Manual
Execution** runs the action only from Reports » Tools » Anomalies. Neither runs on a
quiet network. See [Response actions and
Webhook](https://docs.andrisoft.com/wanguard/latest/Configuration__Network__Policy__Response.html#webhook)
and [Attributes &
Tokens](https://docs.andrisoft.com/wanguard/latest/Appendix_4__Conditional_Parameters__Dynamic_Parameters.html).
An anomaly notification, periodic anomaly refresh or manual execution is not proof that
Wanguard or its sensors are healthy, and does not refresh a watch: [attack reports never
refresh a heartbeat watch](../../reference/api.md#detector-heartbeat).

The `X-Wanguard-Signature` HMAC authenticates this webhook adapter only. The heartbeat
endpoint requires a source-bound ingest bearer token (see [Detector
heartbeat](../../reference/api.md#detector-heartbeat)); the Wanguard signature cannot
authenticate there. To watch Wanguard liveness, a separate scheduler must check actual
Wanguard service or sensor/feed evidence and send `POST /v1/detectors/heartbeat` with
that token and the watch settings in [Detector
heartbeats](../../reference/configuration.md#detector-heartbeats). A cron POST on its
own proves only that cron runs. Wanguard's Webhook body carries no counter age, so leave
`heartbeat_traffic` off. When no independent check of Wanguard exists, leave the
heartbeat watch off and use Wanguard's own monitoring.

## 1. Start in dry-run

Set `mode: dry-run` in the controller's `prefixd.yaml` and restart it; reloading
`correlation.yaml` does not change the mode. Export `PREFIXD_API` (here
`https://prefixd.example.com`) and an Operator or Admin `PREFIXD_TOKEN`. Confirm:

```bash
prefixdctl status | grep '^Mode:'
```

It must say `Mode: dry-run`. Stop if it says `enforced` or `unavailable`, and follow the
[dry-run rollout](../../cookbook/dry-run-rollout.md), including its warning that an existing
enforced deployment with active rules must clear them first.

## 2. Set the Wanguard Response action

Add one **Webhook** action to **When an anomaly is detected…** in the Response used by your
host anomaly thresholds. Leave **When an anomaly expires…** empty.

| Setting | Value |
|---|---|
| URL / Method | `POST https://prefixd.example.com/v1/signals/webhook/wanguard` |
| Body | `JSON object` for the sample; see [controls and long attacks](#6-controls-and-long-attacks) for `Message as body` |
| Message / Headers | Leave empty (message is sent but not mapped) |
| Secret | Same value as `PREFIXD_WEBHOOK_WANGUARD_SECRET` in prefixd's environment |
| Verify TLS Certificate | Keep enabled |
| Manual Execution | Disabled |
| Execution Policy | `Precondition expression is true` |
| Precondition Expression | `{direction} = "incoming" and ({cidr} = 32 or {cidr} = 128)` |
| Periodic Execution | Disabled with `JSON object`; see below |

The adapter config's `root_path` filter also accepts only incoming anomalies, so this
precondition is not the only direction guard. Keep it anyway: it stops Wanguard from
sending outgoing or subnet anomalies and logging a failed request when prefixd answers
HTTP 400 or a per-event error.

### Why this recipe sends no unban

The adapter maps no `action` field, so every mapped event is a **ban**. A missing action
means ban, not "do nothing": an end-of-attack message that reached this endpoint would be
treated as another ban (or fail mapping). Never add this Webhook action to **When an
anomaly expires…**.

The vendor has a separate **When an anomaly expires…** panel, but publishes no distinct
end-of-attack payload or state field for it. A generic webhook `unban` would withdraw
this source's live rules at the POP for the victim by vector, not episode or port.
`unknown` selects all vectors and either UDP vector selects both UDP types. A delayed clear
could withdraw a newer ban. Rules end by TTL when updates stop; use the
[dry-run rollout](../../cookbook/dry-run-rollout.md) or a manual prefixd withdrawal to
remove a rehearsal rule early. For the same reason, leave
[`reports_end`](../../reference/configuration.md#open-attacks) out for this source:
when updates stop without an end, the last rule expires at its playbook TTL and prefixd
shows no open attack.

## 3. Add the prefixd adapter

Generate a secret of at least 32 bytes, set it in the controller environment and enter the
same value in Wanguard's **Secret** field. The variable name must start with
`PREFIXD_WEBHOOK_`.

```bash
PREFIXD_WEBHOOK_WANGUARD_SECRET="$(openssl rand -hex 32)" &&
  export PREFIXD_WEBHOOK_WANGUARD_SECRET
```

Merge `sources.wanguard` and `webhook_adapters` into the live `correlation.yaml`; the block
is a complete minimal file for a lab. Do not wrap it in `correlation:` or overwrite other
sources and adapters. In Compose the live file is `/etc/prefixd/correlation.yaml` in the
`prefixd-config` volume; apply changes through **Settings → Detectors → Configuration**,
`PUT /v1/config/correlation` with the complete JSON configuration and the `revision` from a
fresh `GET`, or `POST
/v1/config/reload` after editing the volume. See [generic webhook configuration](../../reference/configuration.md#generic-webhook-adapters).

<!-- wanguard-adapter-config -->
```yaml
enabled: true
min_sources: 1
# For the dry-run sample: missing confidence counts as 0.0. Raise before enforcement.
confidence_threshold: 0.0
sources:
  wanguard:
    weight: 1.0
    type: detector
webhook_adapters:
  - name: wanguard
    description: "Wanguard 9 anomaly webhook"
    enabled: true
    auth:
      type: hmac
      secret_env: PREFIXD_WEBHOOK_WANGUARD_SECRET
      header: X-Wanguard-Signature
      algorithm: sha256
    root_path: '$[?@.direction == "incoming"]'
    fields:
      victim_ip: "$.prefix"
      vector: "$.decoder"
      bps: "$.anomaly_bps"
      pps: "$.anomaly_pps"
      source_id: "$.anomaly_id"
      confidence: "$.confidence"
    default_vector: unknown
    vector_map:
      "TCP+SYN": syn_flood
      "FLOW+SYN": syn_flood
      "TCP+ACK": ack_flood
      "UDP": udp_flood
      "ICMP": icmp_flood
    source_id_prefix: "wanguard-"
```
<!-- /wanguard-adapter-config -->

`root_path` selects the `anomaly` object only when `direction` is `incoming`; field paths
are relative to that object. No match (outgoing, or no `direction`) maps no event: HTTP 400
`code: "validation_failed"`, `error: "invalid request: no events extracted from payload"`. An incoming CIDR
in `prefix` selects the anomaly but fails victim mapping: HTTP 200, `processed: 0`,
`failed: 1`, per-event `code: "validation_failed"`, `error: "invalid IP address in victim_ip"`.

`fields.source_id` becomes the event ID with the `wanguard-` prefix, so a repeated anomaly
ID is a duplicate. `fields.confidence` reads optional `anomaly.confidence`; the published
JSON object has none, so missing confidence counts as 0.0. `severity` is traffic divided by
threshold and is not mapped. `fields.vector` reads optional `decoder`: the published JSON
object sample has none, so it uses `default_vector: unknown`; the `Message as body`
template sends it. The shipped `unknown_conservative` playbook has no correlation override,
so `confidence_threshold: 0.0` lets this dry-run sample reach a rule; change it before
leaving dry-run.

### Vector normalization

Wanguard's built-in decoder names are documented in [Custom Decoders](https://docs.andrisoft.com/wanguard/latest/Configuration__General_Settings__Custom_Decoders.html#built-in-decoders).
This recipe normalizes them as follows; `Message as body` supplies `{decoder}` and the
published JSON object sample supplies no decoder, so it stays `unknown`.

| Wanguard `{decoder}` | prefixd vector | Reason |
|---|---|---|
| `TCP+SYN`, `FLOW+SYN` | `syn_flood` | SYN is set and ACK is unset |
| `TCP+ACK` | `ack_flood` | SYN is unset and ACK is set |
| `UDP` | `udp_flood` | UDP rate anomaly; Wanguard sends no destination ports |
| `ICMP` | `icmp_flood` | ICMP/ICMPv6 rate anomaly |
| `IP`, `IPV4`, `IPV6`, `TCP`, `OTHER`, `FRAGMENT`, `FLOWS`, flag variants such as `TCP+SYNACK`, and port-specific decoders such as `DNS`, `NTP`, `MEMCACHED`, `SNMP`, `SSDP` and `CLDAP` | `unknown` | aggregate, incomplete or port-only evidence; no ports are sent |
| unmapped [prefixd vector name](generic-webhook.md#vector-normalization), e.g. `icmp_flood` | unchanged | `vector_map` is not an allowlist |
| missing or unrecognized decoder | `unknown` | `default_vector` |

## 4. Preview one sample

Use an Operator or Admin token. Preview takes a normalized event and does not read the
adapter mapping; check inventory and policy first:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
curl -K - --fail-with-body "https://prefixd.example.com/v1/events/preview" -H 'Content-Type: application/json' \
  --data '{"event":{"source":"wanguard","victim_ip":"203.0.113.10","vector":"unknown","bps":9437184000,"pps":1843200},"policy":{"kind":"loaded"}}'
```

With the sample inventory and shipped playbooks, expect `policy.status: "selected"`,
`unknown_conservative` in `policy.attempts`, and a rule with `action_type: "police"`,
`rate_bps: 1000000`, `ttl_seconds: 60`, `check: "passed"`. Adjust inventory, playbooks or
thresholds until it matches. Preview checks policy and current guardrails only; ingest
checks again.

## 5. Send one signed sample

Save the published JSON object sample (with `203.0.113.10` in place of the vendor's
`192.0.2.10`) as `wanguard-sample.json`:

```json
{
  "event": "anomaly", "time": 1796550075, "message": "NTP attack on 203.0.113.10",
  "anomaly": {
    "anomaly_id": 4711, "prefix": "203.0.113.10", "ip_group": "Customer-A", "anomaly": "NTP pkts/s > 100000",
    "direction": "incoming", "domain": "internal IP", "class": "threshold", "unit": "pkts/s", "rule_value": 100000, "sensor": "Edge-1 [et-0/0/1]",
    "ipzone": "Main IP Zone", "response": "Mitigation", "anomaly_pps": 1843200, "anomaly_bps": 9437184000, "value": 1843200, "severity": 18.43, "link_severity": 9,
    "from_unixtime": 1796550065, "until_unixtime": 1796550075, "duration": 10, "total_pps": 1851000, "total_bps": 9480000000, "filters": 0, "filtering_rules": 0
  }
}
```

Sign the exact bytes sent with the same secret prefixd holds:

```bash
python3 - <<'PY'
import hashlib, hmac, os, urllib.request
body = open("wanguard-sample.json", "rb").read()
secret = os.environ["PREFIXD_WEBHOOK_WANGUARD_SECRET"].encode()
signature = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
headers = {"Content-Type": "application/json", "X-Wanguard-Signature": signature}
request = urllib.request.Request("https://prefixd.example.com/v1/signals/webhook/wanguard", data=body, headers=headers, method="POST")
with urllib.request.urlopen(request) as response: print(response.read().decode())
PY
```

In dry-run, expect HTTP 200, `processed: 1`, `failed: 0`, `results[0].status: "accepted"`
and a `mitigation_id`. The event has source `wanguard`, external event ID `wanguard-4711`,
victim `203.0.113.10`, vector `unknown`, `bps: 9437184000`, `pps: 1843200`, action `ban`, no
confidence, and `raw_details` set to the selected `anomaly` object. The rule is simulated
police at 1 Mbit/s for 60 seconds (`unknown_conservative`). Check both records:

```bash
prefixdctl events list --source wanguard --limit 5
prefixdctl mitigations list --status active
```

The event outcome is `dry_run`; the mitigation has `origin_mode: dry-run`. No speaker call
or router rule is made; the dashboard shows the same records.

## 6. Controls and long attacks

- **Wrong signature:** changed byte or secret gives HTTP 401 `code: "webhook_signature_invalid"`, storing nothing.
- **Missing victim:** removing `anomaly.prefix` gives HTTP 200 `processed: 0`, `failed: 1`, `code: "validation_failed"`,
  `error: "required field 'victim_ip' missing from payload"`, storing nothing.
- **Outgoing or missing direction:** `root_path` selects nothing, so HTTP 400
  `code: "validation_failed"`, `error: "invalid request: no events extracted from payload"`, storing nothing.
  Keep the Wanguard precondition to avoid these ERROR logs.
- **Subnet anomaly:** an incoming CIDR in `anomaly.prefix` selects the anomaly but fails
  victim mapping: HTTP 200, `processed: 0`, `failed: 1`, per-event `code: "validation_failed"`,
  `error: "invalid IP address in victim_ip"`, storing nothing. Keep the Wanguard host
  precondition too.

With Periodic Execution **Disabled**, the JSON object creates one event per anomaly; the
rule expires at the playbook TTL. With it **Enabled** and the same JSON object, every update
repeats `anomaly_id`, so prefixd answers `duplicate` and does not extend the TTL. For
periodic refreshes and nonzero confidence, use **Message as body** with Content-Type
`application/json` and Periodic Execution **Enabled**:

```json
{
  "anomaly": {
    "anomaly_id": "{anomaly_id}:{duration}", "prefix": "{prefix}", "direction": "{direction}", "decoder": "{decoder}", "anomaly_bps": {latest_anomaly_bps}, "anomaly_pps": {latest_anomaly_pps}, "confidence": 0.8
  }
}
```

Keep the host-only precondition and `{direction}` token. A literal `incoming`
would turn outgoing refreshes into bans. Wanguard does not escape tokens in
`Message as body`. Avoid free text such as `{anomaly}` or `{message}`. If a
decoder name can contain quotes, backslashes or control characters, remove
`"decoder": "{decoder}",` from the template and omit `fields.vector`. Removing
the mapping alone cannot fix invalid JSON.

Set `confidence` yourself (not `{severity}`) and raise `confidence_threshold`
above 0.0 before enforcement. Check that `{duration}` advances in the execution
log. A new ID extends the rule; a duplicate does not. Set TTL above the update
interval (5 seconds Packet Sensor, 5–60 Flow Sensor) plus delivery margin
(30-second timeout). The dry-run sample uses the shipped 60-second policy.

## Before leaving dry-run

- Confirm the Wanguard action is only in **When an anomaly is detected…**, with the incoming host precondition and no expiry-panel webhook.
- Raise `confidence_threshold` from 0.0 and send a real `anomaly.confidence` or add corroboration.
- Review the matched playbook, host-wide police rate, TTL and policy omissions in the preview and dashboard; the adapter maps a decoder to a vector but reports no destination ports, so it cannot narrow by port.
- Clear rehearsal mitigations and follow the [dry-run rollout](../../cookbook/dry-run-rollout.md) before switching to enforced mode; Wanguard-side delivery remains untested here.

Schema: [generic webhook adapters](../../reference/configuration.md#generic-webhook-adapters) · [Generic Webhook Adapter](generic-webhook.md).
