# Corroborating Signals Quickstart

This guide walks through adding a **corroborating-only telemetry
source** to prefixd — a source whose job is to strengthen ongoing signal
groups without ever being allowed to trigger a mitigation on its own.

Typical use cases:

- Router CPU / control-plane pressure alerts.
- Per-PoP interface utilization spikes.
- Per-customer NetFlow aggregate volumes.
- SNMP traps that don't carry a victim `/32`.

See [ADR 021](../../adr/021-corroborating-signals.md) for the full design.

---

## 1. Declare the source

Edit `configs/correlation.yaml`:

```yaml
sources:
  # Your existing primary detectors stay as they are.
  fastnetmon:
    mode: primary     # default; can trigger mitigations
    weight: 1.0
    type: detector
    confidence_mapping: {}

  # New corroborating source.
  router-cpu:
    mode: corroborating     # strengthens, never triggers
    weight: 0.4             # lower than primaries
    type: telemetry
    confidence_mapping: {}
    match_dimensions:
      - pop            # Match any group whose primary events are in this PoP
      - customer_id    # Or any group for this customer
```

Apply the change through the dashboard's **Config → Correlation** editor, or
send the complete configuration as JSON (the API does not accept YAML). The
route needs an Admin session or an admin API token; the header is read from a
file descriptor (`-H @<(...)`, bash), so the token stays off the command line.
Prepare the edit in two separate blocks: the first fetches the revision before
copying the live base into a private temporary directory; the second sends the
file after you edit it:

```bash
(
  umask 077
  edit_dir="${TMPDIR:-/tmp}/prefixd-config-edit-$(id -u)"
  rm -rf -- "$edit_dir"
  mkdir -p -m 700 -- "$edit_dir"
  # Fetch the revision first, then copy the file that revision belongs to.
  curl -fsS https://prefixd.example.com/v1/config/correlation \
      -H @<(printf 'Authorization: Bearer %s\n' "$PREFIXD_TOKEN") \
      -o "$edit_dir/live.json"
  revision=$(jq -er '.revision' "$edit_dir/live.json")
  # In Compose, stream /etc/prefixd/correlation.yaml from the volume instead.
  cp /etc/prefixd/correlation.yaml "$edit_dir/correlation.yaml"
  python3 -c 'import json,sys,yaml; json.dump(yaml.safe_load(sys.stdin), sys.stdout)' \
    < "$edit_dir/correlation.yaml" > "$edit_dir/correlation.json"
  cp "$edit_dir/correlation.json" "$edit_dir/original.json"
  printf 'Edit %s/correlation.json, then run the send block (revision %s).\n' \
    "$edit_dir" "$revision"
)
```

```bash
(
  umask 077
  edit_dir="${TMPDIR:-/tmp}/prefixd-config-edit-$(id -u)"
  if cmp -s "$edit_dir/correlation.json" "$edit_dir/original.json"; then
    echo "Edit $edit_dir/correlation.json before running the send block." >&2
  else
    revision=$(jq -er '.revision' "$edit_dir/live.json")
    jq -n --slurpfile config "$edit_dir/correlation.json" --arg revision "$revision" \
        '{config: $config[0], revision: $revision}' > "$edit_dir/put.json"
    status=$(curl -sS -o "$edit_dir/reply.json" -w '%{http_code}' \
        -X PUT https://prefixd.example.com/v1/config/correlation \
        -H @<(printf 'Authorization: Bearer %s\n' "$PREFIXD_TOKEN") \
        -H 'Content-Type: application/json' \
        --data-binary @"$edit_dir/put.json")
    case "$status" in
      200) echo "Configuration saved." ;;
      409) echo "Configuration changed; follow details.reason, then review and retry." >&2 ;;
      *) cat "$edit_dir/reply.json" >&2 ;;
    esac
  fi
)
```

The PUT replaces the entire file, so start from the live configuration rather
than a checkout copy. In Compose the checkout file is not the live
`/etc/prefixd/correlation.yaml` in `prefixd-config`. `GET` returns an opaque
`revision` that the PUT must send beside `config`; do not send the `GET` body
back as the PUT body because it omits HMAC adapter `secret_env` fields. Stop on
`409 conflict_config_revision` and use its `details.reason`:

- `version_changed`: the running copy is newer. Fetch it, review your changes
  against it, and use its revision.
- `file_changed`: the file on disk changed. Run `POST /v1/config/reload`, then
  fetch the reloaded configuration and use its revision.

The validator rejects:

- `mode: corroborating` with an empty `match_dimensions`.
- `mode: primary` (or omitted) with a non-empty `match_dimensions`.

---

## 2. Emit a signal

Corroborators POST to a different endpoint from primary events, with an
ingest token bound to the corroborating source:

```bash
prefixdctl tokens create --name router-cpu-iad1 --scope ingest --source router-cpu
```

```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
curl -K - -X POST https://prefixd.example.com/v1/signals/corroborator \
     -H 'Content-Type: application/json' \
     -d '{
           "source": "router-cpu",
           "vector": "udp_flood",
           "pop": "iad1",
           "customer_id": "cust_42",
           "confidence": 0.6
         }'
```

Required: `source`, which must be the source the token is bound to: a token
bound to another source, an operator token or an Operator session gets `403`,
and the signal's weight and mode are the bound source's. The signal must also
populate at least one of the source's declared `match_dimensions` (`pop` or
`customer_id` here), or the API returns `400`.

Response:

```json
{
  "signal_id": "…",
  "status": "attached",
  "attached_group_ids": ["…"]
}
```

- `status: attached` — at least one open signal group matched and was
  strengthened.
- `status: cached` — no matching group yet; the signal is held for up
  to `correlation.window_seconds` and drained if a matching primary
  event arrives in that window.

> The v0.16.0 `cached: true` field on this response was always-true
> and was removed in v0.17.0. Branch on `status` instead.

## 3. From the CLI

```bash
prefixdctl send-corroborator \
  --source router-cpu \
  --pop iad1 \
  --customer-id cust_42 \
  --confidence 0.6 \
  --vector udp_flood
```

## 4. Writing a pusher

Minimal Python example (typical use case: a cron loop that scrapes an
SNMP/Prometheus source and forwards high-signal samples):

```python
import os, requests, datetime

API   = os.environ["PREFIXD_API"]
TOKEN = os.environ["PREFIXD_TOKEN"]  # ingest token bound to router-cpu

def post_cpu_alert(pop: str, utilization: float):
    if utilization < 0.85:
        return   # not alarming enough; skip
    payload = {
        "source":      "router-cpu",
        "pop":         pop,
        "confidence":  min(1.0, utilization),
    }
    r = requests.post(
        f"{API}/v1/signals/corroborator",
        json=payload,
        headers={"Authorization": f"Bearer {TOKEN}"},
        timeout=5,
    )
    r.raise_for_status()
    print(datetime.datetime.utcnow(), r.json())
```

## 5. Verify

- Dashboard ▸ Correlation ▸ Signals — shows incoming signals.
- Dashboard ▸ Correlation ▸ Groups ▸ *<group>* — contributing events
  now render with a `corroborating` badge when sourced from a
  corroborating signal.
- Metrics: `prefixd_corroborator_ingested_total{source="router-cpu"}`,
  `prefixd_corroborator_attached_total{source="router-cpu"}`,
  `prefixd_corroborator_expired_total{source="router-cpu"}`.

## 6. Invariants to remember

- **A group without a primary event will not mitigate.** Even if you
  send 10 corroborators and `min_sources=1`, the engine refuses to flip
  `corroboration_met=true` without at least one `/v1/events` post. A primary
  event that arrives while its group is still below the effective thresholds
  is recorded as `awaiting_corroboration` with a `reason` naming the failed
  comparisons; a later corroborator does not change that event's outcome.
- **Declared dimensions are authoritative.** If a source declares
  `match_dimensions: [pop]`, a signal from that source that happens to
  carry a `customer_id` will *not* match groups on customer. Populate
  whatever you like; only declared dimensions are consulted. This keeps
  accidental cross-customer matches from leaking out of a source that
  should only match on PoP.
- **Dimensions match with OR semantics.** Across *declared* dimensions
  only: a source declaring `[pop, customer_id]` matches any group
  sharing its `pop` **or** its `customer_id`, not just both.
- **Vector is optional.** Omitting `vector` lets the signal corroborate
  groups for any attack type in the matching dimensions.
- **Per-source weight still governs derived confidence.** Set a
  conservative weight (e.g. 0.3–0.5) so a single corroborator can't
  single-handedly cross a threshold that should require a targeted
  primary event.

## 7. Known limits

All five PR B follow-ups from the ADR 021 review shipped in v0.17.0.
A few residual operator notes:

- **Mitigation still actuates from the primary path.** A late
  corroborator can flip `corroboration_met` to true on its own (using
  the playbook override stored on the group), but the FlowSpec
  announcement is still triggered by the next primary event for that
  group. Do not retry a primary event that returned `awaiting_corroboration`.
  If the outcome was saved, `/v1/events` returns `409` for the same source
  and event ID. If the write failed, the ban can be evaluated again.
  A later primary event has its own response and outcome. The flag is visible on
  `GET /v1/signal-groups/{id}` and on the dashboard immediately; the
  mitigation lands when a matching primary ingest happens (which, given the
  corroborator just confirmed the group, is usually within seconds).
- **Stale playbook names are conservative.** If an operator removed a
  playbook between group creation and a late corroborator landing,
  recompute will keep the v0.16.0 no-flip behavior. Re-add the
  playbook (or wait for the next primary event with a fresh playbook
  name) to recover.
- **Cache-size gauge is per-source.** Alert on
  `prefixd_corroborator_cache_size{source="..."}` rather than a sum
  to detect a single misconfigured source filling the cache without
  affecting the global view.

## Troubleshooting

| Symptom | Likely cause |
| ------- | ------------ |
| `400 source 'X' is not configured as mode=corroborating` | The source exists in `correlation.yaml` but with `mode=primary` (or no mode). |
| `400 source 'X' requires at least one of its declared match_dimensions` | None of the declared dimensions (`customer_id`/`pop`/`service_id`/`interface`) were populated on the request. |
| `status: cached` but never attaches | No primary event for a matching dimension lands inside `window_seconds`. This is expected when the telemetry fires ahead of the detector; the cache will drain if a primary event arrives in time. |

## See also

- [ADR 021 — Corroborating Signals](../../adr/021-corroborating-signals.md)
- [ADR 018 — Multi-Signal Correlation Engine](../../adr/018-multi-signal-correlation-engine.md)
- `docs/reference/api.md#corroborator-signal` — full API reference.
- `docs/reference/configuration.md` — `sources`/`mode`/`match_dimensions` schema.
