# Wanguard 9 Webhook Recipe

This recipe connects a Wanguard 9 **Webhook** Response action to prefixd's
[generic webhook adapter](generic-webhook.md). It covers one victim host and
incoming traffic only, sends signed anomaly requests to
`POST /v1/signals/webhook/wanguard`, and works in prefixd dry-run first.

**Scope:** one victim host (IPv4 /32 or IPv6 /128), incoming anomalies, ban
only. It does not cover prefixes or subnets, outgoing attacks, end-of-attack
messages or unbans. The published JSON object sample has no port array and no
decoder field; the adapter maps the vector to `unknown` and the shipped
`unknown_conservative` playbook applies.

**Evidence limit:** I tested the adapter against the vendor's published JSON
object sample, not against a running Wanguard system. Wanguard-side
configuration and delivery were not exercised. The vendor sample uses
`192.0.2.10`; the fixtures and examples below use the sample inventory address
`203.0.113.10` instead (both are documentation addresses).

## What Wanguard sends

Read from the vendor's latest documentation on 2026-12-22:

- [Response actions and Webhook](https://docs.andrisoft.com/wanguard/latest/Configuration__Network__Policy__Response.html#webhook)
  describes the **Webhook** action in Configuration » Network & Policy »
  Response. Its **JSON object** body has top-level `event`, `time`, `message`
  and `anomaly` fields. For an anomaly, `anomaly` carries the brief anomaly
  tokens shown in the sample below.
- When **Secret** is set, the action sends `X-Wanguard-Signature: sha256=<hex>`,
  the HMAC-SHA256 of the raw request body. Wanguard does not retry the request,
  times out after 30 seconds, does not follow redirects, and records an HTTP
  status of 400 or higher as an ERROR in its event log.
- **Periodic Execution** disabled runs the action once per anomaly; enabled
  runs it every 5 seconds for Packet Sensor, Packet Filter, Sensor Cluster and
  Filter Cluster, or every 5–60 seconds for Flow Sensor depending on its
  Granularity.
- [Attributes & Tokens](https://docs.andrisoft.com/wanguard/latest/Appendix_4__Conditional_Parameters__Dynamic_Parameters.html)
  defines `{direction}` (`incoming`/`outgoing`), `{cidr}`, `{prefix}`,
  `{domain}`, `{anomaly_id}`, `{anomaly_bps}`/`{anomaly_pps}` (peak rates),
  `{latest_anomaly_bps}`/`{latest_anomaly_pps}` (latest rates), `{duration}`
  and `{severity}`. `{severity}` is the ratio of peak abnormal traffic to the
  threshold, **not** a confidence score.
- The published JSON object sample's `time` is Unix seconds. prefixd's mapped
  `timestamp` expects an RFC 3339 string, so this recipe leaves `timestamp`
  unmapped and prefixd stores receipt time.

## 1. Set the Wanguard Response action

Add one **Webhook** action to **When an anomaly is detected…** in the Response
used by your host anomaly thresholds. Leave **When an anomaly expires…** empty
for this adapter.

| Setting | Value |
|---|---|
| URL | `https://prefixd.example.com/v1/signals/webhook/wanguard` |
| Method | `POST` |
| Body | `JSON object` for the published sample; see [long attacks and confidence](#long-attacks-and-confidence) for `Message as body` |
| Message | Leave empty (it is sent as the `message` field and is not mapped) |
| Headers | Leave empty |
| Secret | The shared value also set as `PREFIXD_WEBHOOK_WANGUARD_SECRET` in prefixd's environment |
| Verify TLS Certificate | Keep enabled |
| Manual Execution | Disabled |
| Execution Policy | `Precondition expression is true` |
| Precondition Expression | `{direction} = "incoming" and ({cidr} = 32 or {cidr} = 128)` |
| Periodic Execution | Disabled with `JSON object`; see below for refresh |
| Record Execution | Optional, for Wanguard's execution log |

The precondition is the only place that limits the action to incoming host
anomalies. prefixd's JSONPath mapping does not inspect `anomaly.direction` or
the prefix length: if an outgoing or subnet anomaly reaches this adapter, the
adapter treats its `anomaly.prefix` value as a victim address and maps it as a
ban. Keep the precondition in Wanguard. The signed fixture test cannot test
this filter because it runs in prefixd, not Wanguard.

### Why this recipe sends no unban

The adapter maps no `action` field, so every mapped event is a **ban**. A
missing action means ban in the generic webhook adapter, not "do nothing": an
end-of-attack message that reached this adapter would be treated as another
ban (or fail if it has no `anomaly.prefix`). Never add this Webhook action to
**When an anomaly expires…**, and never point an end-of-attack message at the
endpoint.

A generic webhook `unban` would withdraw this source's live rules at the POP
for the victim (and vector if one is mapped; `unknown` selects any vector), not
just the episode or port that sent it. Wanguard's documentation does not
document a distinct end-of-attack JSON body, and a delayed clear could
withdraw a newer ban. Therefore the recipe ends rules by TTL instead: when the
updates stop, prefixd withdraws the rule at its playbook TTL. Use the
[dry-run rollout](../../cookbook/dry-run-rollout.md) or a manual withdrawal in
prefixd when you need to remove a rehearsal rule early.

## 2. Add the prefixd adapter

Generate a shared secret of at least 32 bytes, store it in the controller's
environment, and enter the same value in Wanguard's **Secret** field. The
variable name must start with `PREFIXD_WEBHOOK_`.

```bash
openssl rand -hex 32
# Set PREFIXD_WEBHOOK_WANGUARD_SECRET to that value in the controller environment.
```

Merge the `sources.wanguard` and `webhook_adapters` entries into the live
`correlation.yaml`. The block below is a complete minimal file for a lab; do not
wrap it in a `correlation:` key, and do not overwrite other sources or adapters
in an existing file. In Compose the live file is
`/etc/prefixd/correlation.yaml` in the `prefixd-config` volume; apply changes
through the dashboard's Config → Correlation editor, `PUT /v1/config/correlation`
with the complete JSON configuration, or `POST /v1/config/reload` after editing
the volume. See [generic webhook configuration](../../reference/configuration.md#generic-webhook-adapters)
for the schema and authentication rules.

<!-- wanguard-adapter-config -->
```yaml
enabled: true
window_seconds: 300
min_sources: 1
# For the dry-run sample below: missing confidence counts as 0.0. Raise this
# before enforcement and set confidence or add corroboration.
confidence_threshold: 0.0
default_weight: 1.0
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
    fields:
      victim_ip: "$.anomaly.prefix"
      bps: "$.anomaly.anomaly_bps"
      pps: "$.anomaly.anomaly_pps"
      source_id: "$.anomaly.anomaly_id"
      confidence: "$.anomaly.confidence"
    default_vector: unknown
    source_id_prefix: "wanguard-"
```
<!-- /wanguard-adapter-config -->

`fields.source_id` becomes the event ID with the `wanguard-` prefix, so a
repeated anomaly ID is a duplicate. `fields.confidence` reads an optional
`anomaly.confidence` number if one is present; the published JSON object sample
does not contain it, so prefixd counts confidence as 0.0. The sample's
`severity` field is peak traffic divided by the threshold and is deliberately
not mapped as confidence. The shipped `unknown_conservative` playbook has no
correlation override, so `confidence_threshold: 0.0` is what lets this dry-run
sample reach a rule; change it before leaving dry-run.

## 3. Preview one sample

Use an Operator or Admin token for the preview, not the detector credential.
The preview takes a normalized event and does not read the adapter's field
mapping. Check the matched inventory and policy before sending anything:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
curl -K - --fail-with-body "https://prefixd.example.com/v1/events/preview" \
  -H 'Content-Type: application/json' \
  --data '{"event":{"source":"wanguard","victim_ip":"203.0.113.10","vector":"unknown","bps":9437184000,"pps":1843200},"policy":{"kind":"loaded"}}'
```

With the sample inventory and shipped playbooks, expect
`policy.status: "selected"`, an entry for `unknown_conservative` in
`policy.attempts`, and one rule with `action_type: "police"`,
`rate_bps: 1000000`, `ttl_seconds: 60`, and `check: "passed"`. Adjust
inventory, playbooks or thresholds until the preview matches what you want.
Preview checks policy and current guardrails only; ingestion checks again.

## 4. Send one signed sample

Save this published JSON object sample (with the sample inventory address
`203.0.113.10` in place of the vendor's `192.0.2.10`) as
`wanguard-sample.json`:

```json
{
  "event": "anomaly",
  "time": 1796550075,
  "message": "NTP attack on 203.0.113.10",
  "anomaly": {
    "anomaly_id": 4711,
    "prefix": "203.0.113.10",
    "ip_group": "Customer-A",
    "anomaly": "NTP pkts/s > 100000",
    "direction": "incoming",
    "domain": "internal IP",
    "class": "threshold",
    "unit": "pkts/s",
    "rule_value": 100000,
    "sensor": "Edge-1 [et-0/0/1]",
    "ipzone": "Main IP Zone",
    "response": "Mitigation",
    "anomaly_pps": 1843200,
    "anomaly_bps": 9437184000,
    "value": 1843200,
    "severity": 18.43,
    "link_severity": 9,
    "from_unixtime": 1796550065,
    "until_unixtime": 1796550075,
    "duration": 10,
    "total_pps": 1851000,
    "total_bps": 9480000000,
    "filters": 0,
    "filtering_rules": 0
  }
}
```

Sign the exact bytes sent, with the same secret prefixd holds:

```bash
python3 - <<'PY'
import hashlib, hmac, os, urllib.request

body = open("wanguard-sample.json", "rb").read()
signature = "sha256=" + hmac.new(
    os.environ["PREFIXD_WEBHOOK_WANGUARD_SECRET"].encode(), body, hashlib.sha256
).hexdigest()
request = urllib.request.Request(
    "https://prefixd.example.com/v1/signals/webhook/wanguard",
    data=body,
    headers={
        "Content-Type": "application/json",
        "X-Wanguard-Signature": signature,
    },
    method="POST",
)
with urllib.request.urlopen(request) as response:
    print(response.read().decode())
PY
```

In dry-run, expect HTTP 200, `processed: 1`, `failed: 0`, and
`results[0].status: "accepted"` with a `mitigation_id`. The event is stored with
source `wanguard`, external event ID `wanguard-4711`, victim `203.0.113.10`,
vector `unknown`, `bps: 9437184000`, `pps: 1843200`, action `ban` and no
confidence. The dry-run rule is a simulated police rule for 1 Mbit/s with a
60-second TTL (the shipped `unknown_conservative` playbook).

Check both records:

```bash
prefixdctl events list --source wanguard --limit 5
prefixdctl mitigations list --status active
```

The event outcome is `dry_run`. The mitigation has `origin_mode: dry-run`; no
speaker call or router rule is made. The dashboard shows the same event and
simulated rule.

## 5. Controls and failure behavior

- **Wrong signature:** change one byte of the body or use another secret. The
  endpoint answers HTTP 401 with `code: webhook_signature_invalid` and stores no
  event or rule. Wanguard records the failed request as an ERROR
  and does not retry it.
- **Missing victim:** remove `anomaly.prefix` from a signed copy. The endpoint
  answers HTTP 200 with `processed: 0`, `failed: 1`, and
  `results[0].status: "error"`, `code: "validation_failed"`, `error: "required
  field 'victim_ip' missing from payload"`. No event or rule is stored.
- **Outgoing or subnet anomaly:** prefixd's mapping cannot reject these; the
  Wanguard precondition must. If the precondition is missing, an outgoing
  anomaly is mapped as a ban on its `anomaly.prefix`. Do not enable the action
  without the precondition.

## Long attacks and confidence

The published JSON object has a stable `anomaly_id` and no confidence. With
Periodic Execution **Disabled**, it creates one event per anomaly; if the
attack continues past the playbook TTL, the rule expires at that TTL. With
Periodic Execution **Enabled** and the same JSON object, every update repeats
`anomaly_id`, so prefixd answers `duplicate` and does not extend the TTL.

For periodic refreshes and a nonzero confidence, use **Message as body** with
Content-Type `application/json` and Periodic Execution **Enabled**. This is a
locally rendered body using Wanguard tokens, not a vendor-published payload;
it keeps the same `anomaly` field paths as the adapter config:

```json
{
  "anomaly": {
    "anomaly_id": "{anomaly_id}:{duration}",
    "prefix": "{prefix}",
    "anomaly_bps": {latest_anomaly_bps},
    "anomaly_pps": {latest_anomaly_pps},
    "confidence": 0.8
  }
}
```

Set `confidence` to the value you want prefixd to use (it is not
`{severity}`), and raise `confidence_threshold` above 0.0 before enforcement.
The first event has ID `wanguard-4711:10`; each periodic update should have a
new `{duration}` and therefore a new event ID, extending the existing rule
until updates stop and the TTL ends. Check Wanguard's execution log that
`duration` increases on each periodic run; if two sends share the same duration,
prefixd treats the second as a duplicate and does not extend the TTL. Wanguard
does not escape tokens in `Message as body`, so keep the template's numeric
tokens and host-only precondition and do not insert free-text tokens into the
JSON.

Set the playbook TTL longer than the periodic cadence plus delivery margin
(5 seconds for Packet Sensor, 5–60 seconds for Flow Sensor, with a 30-second
Wanguard timeout). If updates stop for any reason, the rule expires at the
TTL. The dry-run sample uses the shipped `unknown_conservative` policy (60
seconds); choose a playbook and TTL that match your attack duration and
refresh cadence.

## Before leaving dry-run

- Confirm Wanguard's Webhook action is only in **When an anomaly is detected…**,
  with the incoming host precondition and no expiry-panel webhook.
- Raise `confidence_threshold` from 0.0 and either send a real
  `anomaly.confidence` value (the Message as body template above) or add a
  corroborating source.
- Review the matched playbook, host-wide police rate, TTL and any policy
  omissions in the preview and dashboard. The adapter cannot report ports or
  protocol decoders, so this recipe cannot narrow by port.
- Confirm the rule expires when updates stop and that the TTL exceeds the
  refresh cadence; check that the event has the expected victim, event ID and
  rates.
- Clear rehearsal mitigations and follow the
  [dry-run rollout](../../cookbook/dry-run-rollout.md) before switching the
  controller to enforced mode. Wanguard-side sender configuration and delivery
  remain untested by this repository's fixture.

The adapter's schema is in
[configuration.md § Generic Webhook Adapters](../../reference/configuration.md#generic-webhook-adapters);
the general signed-request and mapping rules are in
[Generic Webhook Adapter](generic-webhook.md).
