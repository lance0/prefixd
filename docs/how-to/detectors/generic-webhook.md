# Generic Webhook Adapter

The generic webhook adapter lets you integrate any detector or telemetry system that can POST JSON, without writing Rust code. You declare one or more named adapters in `correlation.yaml`, and each becomes a fully-authenticated endpoint at `POST /v1/signals/webhook/{name}` that feeds events into the standard correlation and mitigation pipeline.

> For integrations that prefixd ships natively — Alertmanager, FastNetMon — use the dedicated endpoints (`/v1/signals/alertmanager`, `/v1/signals/fastnetmon`). For worked generic-adapter recipes, see [Kentik](kentik.md) (bearer) and [Wanguard 9](wanguard.md) (signed).

Attack events never refresh a [heartbeat watch](../../reference/api.md#detector-heartbeat).
See [Alertmanager Watchdog](alertmanager.md) for a separate notification path.
Neither the [Kentik](kentik.md#detector-liveness) nor the
[Wanguard](wanguard.md#detector-liveness) recipe sends periodic checks on a quiet link.
Leave the watch off without an independent service or feed check. An adapter
signature cannot replace the source-bound ingest token.

## When to use it

- Commercial DDoS appliances (Radware DefensePro, NETSCOUT Arbor, A10 Thunder)
- Cloud alerting (GCP Cloud Armor, AWS Shield Advanced events, Cloudflare)
- Internal abuse / anomaly-detection platforms that emit JSON webhooks
- Quick prototyping of new signal sources before deciding whether they warrant a native adapter

See ADR 020 for design rationale.

## Check what an event would do

Export `PREFIXD_API` (here `https://prefixd.example.com`) and an Operator or
Admin `PREFIXD_TOKEN` (Admin for the configuration change below). Send the normalized
event, not the webhook payload. Replace `sample` with the adapter name and
use a victim in your inventory.

```sh
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
curl -K - --fail-with-body "https://prefixd.example.com/v1/events/preview" \
  -H 'Content-Type: application/json' \
  --data '{"event":{"source":"sample","victim_ip":"203.0.113.10","vector":"udp_flood","top_dst_ports":[53]},"policy":{"kind":"loaded"}}'
```

Read `policy.attempts` to see which playbook won and why earlier ones failed.
Check `policy.rules`, each rule's `check`, `policy.omitted_dst_ports` and
`policy.disallowed_dst_ports` before enabling the detector. The preview doesn't
read the adapter's field mapping. An adapter on a detector allowlist also needs
`fields.source_id` to resolve for every ban, or prefixd refuses the payload.
[Preview](../../reference/api.md#preview-an-attack-event) doesn't save or
announce anything. **Policy and current checks only. Ingest checks again.**

## Start in dry-run

Set `mode: dry-run` in `prefixd.yaml` and restart the controller; reloading
`correlation.yaml` does not change the mode. Confirm with:

```bash
prefixdctl status | grep '^Mode:'
```

It must say `Mode: dry-run`. Stop if it says `enforced` or `unavailable`, and follow the
[dry-run rollout](../../cookbook/dry-run-rollout.md), including its warning that an
existing enforced deployment with active rules must clear them first. In dry-run, ingest
still stores events and creates audited mitigations, but sends nothing to the speaker.

## End-to-end example: Radware DefensePro

This walkthrough integrates a hypothetical Radware DefensePro alert stream. Radware posts signed JSON with an HMAC-SHA256 signature in the `X-Signature-SHA256` header.

**Fixture-qualified example only:** Radware DefensePro is a hypothetical sender and the
payload below is not taken from vendor documentation. The page's adapter block, sample
payload and unban payload are parsed and sent through a dry-run controller by
`tests/integration_generic_webhook.rs`; no Radware system, delivery or timing was tested.

**Scope:** one victim host per alert, incoming traffic only, starting in dry-run. The
adapter maps no direction or outgoing rate fields, so an outgoing-only alarm sent here
looks undirected and can create a rule. Filter outgoing alerts at the sender or in
`root_path` before they reach this endpoint. Sender-supplied `_prefixd` keys are
discarded.

### 1. Create the shared secret

Generate a random HMAC key, store it wherever you already store prefixd secrets (Docker Compose env file, Kubernetes `Secret`, systemd `EnvironmentFile`, etc.), and export it as the environment variable you'll reference from `correlation.yaml`:

```bash
PREFIXD_WEBHOOK_RADWARE_SECRET="$(openssl rand -hex 32)" &&
  export PREFIXD_WEBHOOK_RADWARE_SECRET
```

The secret must be present at prefixd startup; it is read from the environment, **not** from YAML. The API will never return it. The variable must start with `PREFIXD_WEBHOOK_` and hold at least 32 bytes; startup, reload and the correlation editor refuse anything else, so a configuration change cannot point an adapter at a guessable variable such as `PATH`.

### 2. Add the adapter to the correlation config

Put correlation configuration in the controller's `correlation.yaml` with
top-level keys. Do not wrap it in `correlation:`. The inline section in
`prefixd.yaml` is only a fallback for installations without a standalone file;
Compose always seeds `correlation.yaml` into `prefixd-config`, so an inline
adapter is never read there.

**Standalone `configs/correlation.yaml`:**

<!-- generic-webhook-adapter-config -->
```yaml
enabled: true
# … your existing correlation settings …

sources:
  radware:
    weight: 1.2
    type: detector

webhook_adapters:
  - name: radware
    description: "Radware DefensePro alert stream"
    enabled: true
    auth:
      type: hmac
      secret_env: PREFIXD_WEBHOOK_RADWARE_SECRET
      header: X-Signature-SHA256
      algorithm: sha256
    root_path: "$.alerts[*]"
    fields:
      victim_ip: "$.target.ip"
      vector: "$.alert_type"
      timestamp: "$.time"
      bps: "$.traffic.bps"
      pps: "$.traffic.pps"
      confidence: "$.score"
      source_id: "$.id"
      top_dst_ports: "$.ports"
      top_src_ports: "$.reflectors.ports"
      action: "$.action"
    vector_map:
      UDP_FLOOD: udp_flood
      SYN_FLOOD: syn_flood
      DNS_AMP: udp_amplification
      NTP_AMP: udp_amplification
    default_vector: unknown
    confidence_scale: 100
    source_id_prefix: "radware-"
```
<!-- /generic-webhook-adapter-config -->

In Compose the live file is `/etc/prefixd/correlation.yaml` in the
`prefixd-config` volume; editing `configs/correlation.yaml` in the checkout has
no effect. Add the adapter under **Settings → Detectors → Configuration** in the
dashboard, or through the API, which takes JSON. The API needs an admin API
token in `PREFIXD_TOKEN`; `-H @<(...)` (bash) keeps it off the command line.
Fetch the running configuration with its `revision`:

```bash
file=prefixd-correlation.json
if [ -e "$file" ]; then
  echo "$file is left from an earlier edit; send it or delete it first." >&2
else
  curl -fsS https://prefixd.example.com/v1/config/correlation -o "$file" \
    -H @<(printf 'Authorization: Bearer %s\n' "$PREFIXD_TOKEN")
fi
```

Edit `config` in that file and leave `revision` alone, then send the file back:

```bash
curl -sS --fail-with-body -X PUT https://prefixd.example.com/v1/config/correlation \
  -H @<(printf 'Authorization: Bearer %s\n' "$PREFIXD_TOKEN") \
  -H 'Content-Type: application/json' \
  --data-binary @prefixd-correlation.json && rm prefixd-correlation.json
```

The `PUT` replaces the whole file, without the comments of a hand-written one,
and takes effect at once. A refusal changes nothing and keeps your edited file.
On `409 conflict_config_revision`, rename that file, follow `details.reason`,
fetch again and repeat your change:

- `version_changed`: someone saved a newer configuration.
- `file_changed`: the file on disk was edited. Run `POST /v1/config/reload`
  before you fetch.

If you edit the file in the volume directly, `POST /v1/config/reload` re-reads
it.

### 3. Configure Radware to POST

Point Radware at:

```
POST https://prefixd.example.com/v1/signals/webhook/radware
Content-Type: application/json
X-Signature-SHA256: <hex HMAC-SHA256 of the raw body, computed with PREFIXD_WEBHOOK_RADWARE_SECRET>
```

A sample payload, after Radware-side HMAC:

<!-- generic-webhook-sample-payload -->
```json
{
  "alerts": [
    {
      "id": "alert-12345",
      "time": "2026-04-18T19:23:00Z",
      "alert_type": "UDP_FLOOD",
      "target": { "ip": "203.0.113.10" },
      "traffic": { "bps": 1800000000, "pps": 1200000 },
      "ports": [53, 123],
      "score": 87,
      "action": "ban"
    },
    {
      "id": "alert-12346",
      "time": "2026-04-18T19:24:00Z",
      "alert_type": "NTP_AMP",
      "target": { "ip": "203.0.113.11" },
      "traffic": { "bps": 9600000000, "pps": 2500000 },
      "reflectors": { "ports": [123] },
      "score": 92,
      "action": "ban"
    }
  ]
}
```
<!-- /generic-webhook-sample-payload -->

prefixd resolves the mapping in order:

1. **`root_path: "$.alerts[*]"`** iterates the array, producing one `AttackEventInput` per alert.
2. **`fields.victim_ip: "$.target.ip"`** extracts the victim IP (relative to each alert node).
3. **`vector_map`** translates `alert_type` first. It is not an allowlist: prefixd also accepts unmapped [vector names](#vector-normalization) verbatim.
4. **`fields.top_src_ports`** copies the reflector source ports (`[123]`) into the second event's `top_src_ports`. prefixd keeps only ports in its [reflector-port library](../../reference/configuration.md#amplification), and handles the event as `udp_flood` when none remain or no `udp_amplification` playbook exists. The default library includes 53, so a source-port rule containing it also drops the victim's replies from external DNS resolvers. The field is read on bans only, and anything other than an array of ports 0–65535 is a per-event error.
5. **`confidence_scale: 100`** divides the extracted `score` (87) to produce `0.87`.
6. **`source_id_prefix`** prepends `radware-` to `alert-12345` for the event ID.

### Vector normalization

| Radware `alert_type` | prefixd vector | Notes |
|---|---|---|
| `UDP_FLOOD` | `udp_flood` | plain UDP flood |
| `SYN_FLOOD` | `syn_flood` | SYN flood |
| `DNS_AMP`, `NTP_AMP` | `udp_amplification` | source ports are intersected with the reflector library; falls back to `udp_flood` with no library port or no amplification playbook |
| `udp_flood`, `udp_amplification`, `syn_flood`, `ack_flood`, `icmp_flood`, `unknown` | unchanged | exact, case-sensitive prefixd names |
| missing or any other string | `unknown` | `default_vector` |

`fields.top_dst_ports` takes one array of ports 0–65535, the same shape rules as
`top_src_ports`. Port 0 is accepted and means fragments or unknown: policy removes it
before allowed-port filtering, the eight-port limit and splitting, so `[0]` behaves like
a report with no destination ports, skips `require_top_ports` playbooks and can select a
broader later playbook. `[0, 53]` makes a rule for 53 only and sets
`port_coverage.port_zero_reported`. A bad entry, wrong type or multiple matches rejects
the event.

### Each field path selects one value

Every `fields.*` JSONPath must select at most one value. A missing path keeps
that field's default: `ban` for action, receipt time for timestamp, absent
rates, confidence, source ID and ports, and `unknown` or `default_vector` for
vector. A `null` value keeps that default for action, vector, rates,
confidence, source ID and ports; `victim_ip` is required, so a missing or null
`victim_ip` is refused, and a null `timestamp` refuses a ban and becomes the
receipt time for an unban. Selecting several values rejects that event with
`field '<name>' has wrong type in payload (expected one value)`. Each path in a
`computed` transform is also limited to one value. Use `[*]` only in
`root_path`; select one value in every field path, for example `$.alert_type`,
not `$.alert_types[*]`.

An unban still reaches its rules when `timestamp`, `bps`, `pps`, `confidence`,
`top_dst_ports` or `top_src_ports` selects several values or a bad value: those
fields are dropped as with a bad value. Several matches on `action`, `vector`,
`victim_ip` or `source_id` reject the event. An action path that selects two
`"unban"` values is an error, never a defaulted ban.

The adapter then calls the standard `handle_ban` path, which runs guardrails, correlation, and FlowSpec announcement exactly as if the event had come from the native API. If a ban's confidence is missing or null, or the mapped `score` is absent, it counts as 0.0; when that leaves the signal group below its effective thresholds, the item is processed with `status: "awaiting_corroboration"` and a `reason`, not `status: "error"`. A mapped `score` that is present but not a number, such as the string `"0.9"`, also counts as 0.0; its `reason` says `mapped webhook score was unusable` instead of `confidence not sent`.

Map each port field to one array of JSON integers, such as `[53, 123]`,
not `"53,123"` or `["53", "123"]`. Use `$.ports`, not `$.ports[*]`.
A missing field, `null` or `[]` reports no ports and can produce a rule
without a port match. An invalid entry rejects the entire ban, not just
that entry. Unbans ignore both port fields. For detector action bans,
destination ports follow the [destination-port selection and
splitting rules](../../reference/api.md#destination-ports-and-splitting).
Resending with a new event ID and the same report omits the same ports again;
only a manual rule or a shorter report covers omitted ports.

Save the JSON block above as `radware-sample.json` and sign the exact bytes sent:

```bash
python3 - <<'PY'
import hashlib, hmac, os, urllib.request
body = open("radware-sample.json", "rb").read()
secret = os.environ["PREFIXD_WEBHOOK_RADWARE_SECRET"].encode()
signature = hmac.new(secret, body, hashlib.sha256).hexdigest()
headers = {"Content-Type": "application/json", "X-Signature-SHA256": signature}
request = urllib.request.Request(
    "https://prefixd.example.com/v1/signals/webhook/radware",
    data=body, headers=headers, method="POST")
with urllib.request.urlopen(request) as response:
    print(response.read().decode())
PY
```

In dry-run, expect HTTP 200, `processed: 2`, `failed: 0` and both results `accepted`, with
events `radware-alert-12345` and `radware-alert-12346`. Resending the same bytes answers
both as `duplicate` without extending either rule.

### 4. Verify

Check the controller log for the webhook:

```bash
docker compose logs prefixd-rustbgpd | grep webhook
```

In the dashboard, open **Settings → Detectors → Signals**. Events should appear with `source: radware`. If you've configured correlation weights, the adapter contributes at weight 1.2 per the `sources.radware` entry.

### 5. Unban and attacks that outlive their rule

If the detector sends an unban, map its attack ID to `fields.source_id` and its ban and
unban state to `fields.action`, then add the adapter's name under `sources` with
[`reports_end: true`](../../reference/configuration.md#open-attacks). The HMAC adapter in
this page already maps both fields. An unban payload keeps the same `id` and
`alert_type` and sets `action: "unban"`. It selects this source's live rules for
the victim at this POP by vector. Either UDP vector selects both `udp_flood` and
`udp_amplification`; `unknown` selects all vectors:

<!-- generic-webhook-unban-payload -->
```json
{
  "alerts": [
    {
      "id": "alert-12345",
      "time": "2026-04-18T19:25:00Z",
      "alert_type": "UDP_FLOOD",
      "target": { "ip": "203.0.113.10" },
      "traffic": { "bps": 0, "pps": 0 },
      "score": 87,
      "action": "unban"
    }
  ]
}
```
<!-- /generic-webhook-unban-payload -->

Replace `radware-sample.json` with this block and rerun the signing command
while the rule is live. Expect HTTP 200, `processed: 1`, `status: "withdrawn"`
and the withdrawn `mitigation_id`. A resend reuses the original targets.
The first clear can withdraw a newer rule, so do not send delayed clears.
If a matching end arrived before the ban, expect HTTP 200 with item status
`attack_already_ended`. No rule was created. Use a fresh ID for each attack.

With `reports_end: true`, prefixd shows each ban as open until its unban, sends
`attack.unprotected` when an open attack has no live rule, when some rules were
refused and at least one is live, or when the answer is `unknown` whether or not
a rule is live, and renews a qualifying live FlowSpec rule at half TTL up to its
automatic stop. `attack.unprotected` is sent once per attack for that state,
independently of `attack.ending`. Renewal needs no repeated
ban: one report with an ID keeps the rule alive while the attack stays open.
A TTL of 600 seconds is recommended with `reports_end` and is valid under the
default maximum ages.

With a 600-second TTL, prefixd normally tries renewal with five minutes
left instead of one minute for a 120-second TTL. That gives a running
controller more time to recover from a database outage before expiry,
unless the automatic stop is closer. During the outage, prefixd can still
renew the speaker lease up to the [owner-wide TTL bound](../../reference/configuration.md#leased-blackholes).

If prefixd stops renewing the lease because the controller itself stops,
rustbgpd removes leased rules within one lease (60 seconds by default)
plus RIB queue lag, regardless of TTL. Unleased rules, including all GoBGP
rules, can stay on a running speaker past expiry until prefixd returns and
withdraws them.

An unban still withdraws the rule at once. Without an end,
all attacks close at the longer of the two `timers.open_attack_max_age_seconds`
values (six hours from receipt by default). Without `reports_end`, prefixd shows
no open attack; when the detector stops reporting without an end, the last rule
expires at its playbook TTL.

`attack.ending` is due when at most 15 minutes remain to the automatic stop and
at least half of the interval from the rule's start to that stop has passed; the
start is `created_at` unless renewal is blocked, when it is `updated_at`. With
the default ages that is 5:45 hours for a police rule and 45 minutes for a
discard rule. The warning names the rule's mitigation ID when extension is the
remedy. A police rule and its attack close together at 6 hours, so at the age
limit the warning says no further alert will come and to extend the live
enforced FlowSpec rule by ID for longer protection; the attack age does not cap
an operator extension. A discard rule ends at 1 hour while the attack closes at
6 hours, so the warning says the attack stays open without this rule and
`attack.unprotected` follows. A rule at `guardrails.max_lifetime_seconds`, a
blackhole or a dry-run simulation cannot be extended (and a simulation provides
no protection); the warning says what can be done after the rule stops. If the
detector still sees the
attack after the closing time, report it under a fresh event ID; the old ID
stays a duplicate until event cleanup. Otherwise a person can create a new rule
after the rule stops.

## Delivery and retries

Inspect `failed` and each `results[].status` and `code`, even on HTTP 200.

- **Batch:** HTTP 503 if any item has a server error other than `internal_error`
  (for example `storage_unavailable`, `ban_admission_changed` or
  `withdrawal_incomplete`), otherwise HTTP 200. Retry only those transient
  items. Client errors and `internal_error` count in `failed` but do not
  request a retry. Fix the input or stored data first.
- **Completed items:** do not retry. `duplicate` means prefixd already recorded
  the ban. `paused`, `awaiting_corroboration` and `attack_already_ended` do not
  create rules. `unban_deferred` means the hold has not expired, and `rule_kept`
  that the rule stays, mostly because another open attack still needs it.
  `covered` means that a live [blackhole at transit
  providers](../../reference/api.md#blackhole-at-transit-providers) covers the
  address already. prefixd does not confirm the drop.
- **No batch results:** retry connection failures, `408 request_body_timeout`,
  `429 rate_limited` (wait `retry_after_seconds`), gateway `502`/`504` and
  temporary `503` responses. Other `4xx` responses and `internal_error` are final.

Bound retries and preserve order per victim. Keep the same `fields.source_id`
for each event. On a retry without results, resend the original payload.
Sign any changed batch again. Without stable IDs, prefixd cannot identify
replays. A signed unban without an ID fails
with `validation_failed`.

## Schema reference

See [configuration.md § Generic Webhook Adapters](../../reference/configuration.md#generic-webhook-adapters) for the complete field reference.

## JSONPath cheat sheet

The adapter uses RFC 9535 JSONPath (`serde_json_path`):

| Expression | Meaning |
|---|---|
| `$.field` | Root-level field |
| `$.a.b.c` | Nested field |
| `$.items[0]` | Array index |
| `$.items[*]` | Array iteration (use as `root_path`) |
| `$.items[?(@.severity=="critical")]` | Filter expression |
| `$.value \|\| 0` | ⚠️ Not supported — no fallback operator. Use `default_vector` / omit the field instead. |

## Security

- **The credential binds the source.** Every event an adapter maps is stored under the adapter's name as its `source`, so the blackhole and prefix allowlists, correlation weights and `min_sources` read a source the credential proves ([ADR 034](../../adr/034-source-bound-api-tokens.md)). With `auth.type: hmac` the verified signature is the credential, `Authorization` is ignored, and audit rows name `webhook:<adapter>`. With `auth.type: bearer` the sender needs an ingest token bound to the adapter's name (`prefixdctl tokens create --scope ingest --source radware ...`); a token bound to another source, or an operator token, gets 403, and audit rows name `token:<name>`.
- **HMAC is the default.** Use bearer for senders that cannot sign. HMAC carries no timestamp or nonce. Map `fields.source_id` for adapters in `blackhole.detector_sources` or `guardrails.detector_prefix_sources`: a replayed admitted ban returns item status `duplicate`, not HTTP 409. HMAC adapters that map `fields.action` also require `fields.source_id` so a replayed unban reuses its original targets.
- **Constant-time comparison.** Signature verification uses `subtle::ConstantTimeEq` to prevent timing oracles.
- **Secrets never leave the environment.** The YAML carries the env-var name, not the value. `GET /v1/config/correlation` returns the env-var name only.
- **Path validation.** The adapter name is validated against `[a-z0-9-]{1,64}` on every request, so path traversal and injection are not possible via the URL.
- **Names are sources.** The adapter name must match `^[a-z0-9][a-z0-9-]{0,63}$`, so a token can be bound to it.
- **A pause answers `paused`.** While an administrator has [paused automatic mitigations](../troubleshooting.md#automatic-mitigations-are-paused), prefixd stores the ban with item status `paused` and creates nothing. A mapped event ID stays a duplicate after resume.
- **Unbans report their outcome.** An unban result is `withdrawn`, `unban_deferred`, `rule_kept` or `no_active_mitigation`. `rule_kept` means the rule stays, because another open attack still needs it, the report that changed it last has no stored end, or it is a [blackhole at transit providers](../../reference/api.md#blackhole-at-transit-providers). `kept_mitigation_ids` names it; nothing has to be retried. `unban_deferred` means the ban's hold was still open: the rule stays installed until the hold deadline, so the detector should treat it as accepted rather than retry. A failed ban or unban is an `error` counted in `failed`. Only a retryable item triggers `503`, such as `storage_unavailable`, `ban_admission_changed` or `withdrawal_incomplete`; `internal_error` alone leaves the response at `200`. A pending withdrawal intent is reused on resend.
- **No unauthenticated adapters.** `auth.type: none` would let anyone who reaches the controller claim the adapter's source, so it is refused unless `http.auth.mode` is `none`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| HTTP 404 | Adapter name mismatch, or `enabled: false` |
| HTTP 401 with `"missing HMAC signature header"` | Sender didn't include the signature header named in `auth.header` |
| HTTP 403 with `"is not bound to this credential"` | A bearer adapter's token is bound to another source, or is an operator token; mint an ingest token bound to the adapter name |
| HTTP 401 with `"HMAC signature verification failed"` | Shared secret differs between sender and `PREFIXD_WEBHOOK_RADWARE_SECRET`, or the sender hashed a different byte range (e.g. after `Content-Encoding: gzip`) — ensure HMAC is computed over the raw request body prefixd receives |
| HTTP 400 with `malformed JSON payload` | Check JSON syntax and duplicate keys before checking field mappings |
| HTTP 400 with `"no events extracted from payload"` | `root_path` matched zero nodes — verify the expression against a real payload |
| HTTP 200 with per-event `results[].status="error"` and `"required field 'victim_ip' missing from payload"` | JSONPath for `victim_ip` didn't match; verify with `jq` locally |
| HTTP 200 with per-event `results[].status="error"` and `"invalid IP address"` | `victim_ip` extracted but didn't parse as an IP — check for port suffixes or extra whitespace |
| HTTP 200 with per-event `results[].status="error"` and `"invalid value for field 'action'"` | Payload contained an `action` field with something other than `"ban"` or `"unban"` |
| Events appear but `vector: unknown` | Check the mapped value, exact prefixd name and `default_vector` |
| HTTP 200 with per-event `results[].status="error"` and `"field 'top_dst_ports' has wrong type"` or `"field 'top_src_ports' has wrong type"` | Check for multiple JSONPath matches, nonintegers, negative numbers or entries above 65535; port 0 is accepted but never becomes a rule port. Correct the array and resend that event. |
| HTTP 200 with per-event `results[].status="error"` and `"field '<field>' has wrong type in payload (expected one value)"` | The field's JSONPath selected several values. Use a path that selects one value; keep `[*]` in `root_path`. |
| Confidence always 1.0 | `confidence_scale` missing or mis-set; detectors that emit 0–100 need `confidence_scale: 100` |

For mixed results, follow [Delivery and retries](#delivery-and-retries).

## Promoting to a native adapter

If a generic-adapter integration becomes critical and you need source-specific semantics (stateful unban logic, non-JSON payloads, per-detector validation), consider writing a native adapter — see ADR 019 for the architecture and `src/correlation/fastnetmon.rs` for a reference implementation.
