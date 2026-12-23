# Generic Webhook Adapter

The generic webhook adapter lets you integrate any detector or telemetry system that can POST JSON, without writing Rust code. You declare one or more named adapters in `correlation.yaml`, and each becomes a fully-authenticated endpoint at `POST /v1/signals/webhook/{name}` that feeds events into the standard correlation and mitigation pipeline.

> For integrations that prefixd ships natively — Alertmanager, FastNetMon — use the dedicated endpoints (`/v1/signals/alertmanager`, `/v1/signals/fastnetmon`). For worked generic-adapter recipes, see [Kentik](kentik.md) (bearer) and [Wanguard 9](wanguard.md) (signed).

## When to use it

- Commercial DDoS appliances (Radware DefensePro, NETSCOUT Arbor, A10 Thunder)
- Cloud alerting (GCP Cloud Armor, AWS Shield Advanced events, Cloudflare)
- Internal abuse / anomaly-detection platforms that emit JSON webhooks
- Quick prototyping of new signal sources before deciding whether they warrant a native adapter

See ADR 020 for design rationale.

## Check what an event would do

Use an Operator or Admin token, not the detector token. Send the normalized
event, not the webhook payload. Replace `sample` with the adapter name and
use a victim in your inventory.

```sh
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
curl -K - --fail-with-body "$PREFIXD_URL/v1/events/preview" \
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

### 1. Create the shared secret

Generate a random HMAC key, store it wherever you already store prefixd secrets (Docker Compose env file, Kubernetes `Secret`, systemd `EnvironmentFile`, etc.), and export it as the environment variable you'll reference from `correlation.yaml`:

```bash
openssl rand -hex 32   # 64-character hex string
# export PREFIXD_WEBHOOK_RADWARE_SECRET="<paste>"
```

The secret must be present at prefixd startup; it is read from the environment, **not** from YAML. The API will never return it. The variable must start with `PREFIXD_WEBHOOK_` and hold at least 32 bytes; startup, reload and the correlation editor refuse anything else, so a configuration change cannot point an adapter at a guessable variable such as `PATH`.

### 2. Add the adapter to the correlation config

Put correlation configuration in the controller's `correlation.yaml` with
top-level keys. Do not wrap it in `correlation:`. The inline section in
`prefixd.yaml` is only a fallback for installations without a standalone file;
Compose always seeds `correlation.yaml` into `prefixd-config`, so an inline
adapter is never read there.

**Standalone `configs/correlation.yaml`:**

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
  curl -fsS http://prefixd.example.com/v1/config/correlation -o "$file" \
    -H @<(printf 'Authorization: Bearer %s\n' "$PREFIXD_TOKEN")
fi
```

Edit `config` in that file and leave `revision` alone, then send the file back:

```bash
curl -sS --fail-with-body -X PUT http://prefixd.example.com/v1/config/correlation \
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

prefixd resolves the mapping in order:

1. **`root_path: "$.alerts[*]"`** iterates the array, producing one `AttackEventInput` per alert.
2. **`fields.victim_ip: "$.target.ip"`** extracts the victim IP (relative to each alert node).
3. **`vector_map`** translates `UDP_FLOOD` → `udp_flood` and `NTP_AMP` → `udp_amplification` (falls back to `default_vector: unknown` if missing). Vector names must be ones prefixd accepts; an unknown name such as `ntp_amp` falls back to `default_vector`.
4. **`fields.top_src_ports`** copies the reflector source ports (`[123]`) into the second event's `top_src_ports`. prefixd keeps only ports in its [reflector-port library](../../reference/configuration.md#amplification), and handles the event as `udp_flood` when none remain or no `udp_amplification` playbook exists. The default library includes 53, so a source-port rule containing it also drops the victim's replies from external DNS resolvers. The field is read on bans only, and anything other than an array of ports 0–65535 is a per-event error.
5. **`confidence_scale: 100`** divides the extracted `score` (87) to produce `0.87`.
6. **`source_id_prefix`** prepends `radware-` to `alert-12345` for the event ID.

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

### 4. Verify

Tail the logs and look for `ingest_webhook` entries:

```bash
docker compose logs -f prefixd-rustbgpd | grep webhook
```

In the dashboard, open **Settings → Detectors → Signals**. Events should appear with `source: radware`. If you've configured correlation weights, the adapter contributes at weight 1.2 per the `sources.radware` entry.

### 5. Show attacks that outlive their rule

If the detector sends an unban, map its attack ID to `fields.source_id` and its
ban and unban state to `fields.action`, then add the adapter's name under
`sources` with
[`reports_end: true`](../../reference/configuration.md#open-attacks). prefixd
then shows each attack as open until the unban and alerts when it has no rule.
It keeps no rule alive. Leave the key out if the detector sends no unban.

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
- **HMAC is the default.** Bearer is offered for senders that cannot sign. HMAC carries no timestamp or nonce, so an adapter named in `blackhole.detector_sources` or `guardrails.detector_prefix_sources` must map `fields.source_id`: a replayed signed ban then reuses its event ID and gets 409 instead of recreating the mitigation. An HMAC adapter that maps `fields.action` must map `fields.source_id` too, so a replayed signed unban reuses its original targets instead of withdrawing a later ban's mitigation; startup, reload and the editor refuse it otherwise, and an unban whose body yields no ID is refused as that item's `error`.
- **Constant-time comparison.** Signature verification uses `subtle::ConstantTimeEq` to prevent timing oracles.
- **Secrets never leave the environment.** The YAML carries the env-var name, not the value. `GET /v1/config/correlation` returns the env-var name only.
- **Path validation.** The adapter name is validated against `[a-z0-9-]{1,64}` on every request, so path traversal and injection are not possible via the URL.
- **Names are sources.** The adapter name must match `^[a-z0-9][a-z0-9-]{0,63}$`, so a token can be bound to it.
- **A pause answers `paused`.** While an administrator has [paused automatic mitigations](../troubleshooting.md#automatic-mitigations-are-paused), a ban result is `paused` with HTTP 200. prefixd stored the event and created nothing. Do not retry it: its event ID stays a duplicate after resume.
- **Unbans report their outcome.** An unban result is `withdrawn`, `unban_deferred` or `no_active_mitigation`. `unban_deferred` means the ban's hold was still open: the rule stays installed until the hold deadline, so the detector should treat it as accepted rather than retry. One that failed on the controller's side is an `error` counted in `failed`, and the response is `503` so the sender resends; the withdrawal intent is pending, and a resend reuses it.
- **No unauthenticated adapters.** `auth.type: none` would let anyone who reaches the controller claim the adapter's source, so it is refused unless `http.auth.mode` is `none`.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| HTTP 404 | Adapter name mismatch, or `enabled: false` |
| HTTP 401 with `"missing HMAC signature header"` | Sender didn't include the signature header named in `auth.header` |
| HTTP 403 with `"is not bound to this credential"` | A bearer adapter's token is bound to another source, or is an operator token; mint an ingest token bound to the adapter name |
| HTTP 401 with `"HMAC signature verification failed"` | Shared secret differs between sender and `PREFIXD_WEBHOOK_RADWARE_SECRET`, or the sender hashed a different byte range (e.g. after `Content-Encoding: gzip`) — ensure HMAC is computed over the raw request body prefixd receives |
| HTTP 400 with `"invalid JSON"` | Payload isn't valid JSON at all |
| HTTP 400 with `"no events extracted from payload"` | `root_path` matched zero nodes — verify the expression against a real payload |
| HTTP 200 with per-event `results[].status="error"` and `"required field 'victim_ip' missing from payload"` | JSONPath for `victim_ip` didn't match; verify with `jq` locally |
| HTTP 200 with per-event `results[].status="error"` and `"invalid IP address"` | `victim_ip` extracted but didn't parse as an IP — check for port suffixes or extra whitespace |
| HTTP 200 with per-event `results[].status="error"` and `"invalid value for field 'action'"` | Payload contained an `action` field with something other than `"ban"` or `"unban"` |
| Events appear but `vector: unknown` | Raw vector string isn't in `vector_map`; add it, or accept `default_vector` |
| HTTP 200 with per-event `results[].status="error"` and `"field 'top_dst_ports' has wrong type"` or `"field 'top_src_ports' has wrong type"` | Check for multiple JSONPath matches, text, or entries outside 0–65535. Correct the array and resend that event. |
| Confidence always 1.0 | `confidence_scale` missing or mis-set; detectors that emit 0–100 need `confidence_scale: 100` |

Mapping failures never fail the whole batch — they produce per-event `status: "error"` entries with the error message inline, and the overall HTTP status stays `200` so the sender doesn't retry valid events in the same payload.

## Promoting to a native adapter

If a generic-adapter integration becomes critical and you need source-specific semantics (stateful unban logic, non-JSON payloads, per-detector validation), consider writing a native adapter — see ADR 019 for the architecture and `src/correlation/fastnetmon.rs` for a reference implementation.
