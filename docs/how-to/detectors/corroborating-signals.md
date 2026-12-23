# Corroborating Signals Quickstart

This guide walks through adding a **corroborating-only telemetry
source** to prefixd — a source whose job is to strengthen ongoing signal
groups without ever being allowed to trigger a mitigation on its own.

Typical use cases:

- Router CPU / control-plane pressure alerts.
- Per-PoP interface utilization spikes.
- Per-customer NetFlow aggregate volumes.
- SNMP traps that don't carry a victim `/32`.

See [ADR 021](../../adr/021-corroborating-signals.md) for the full design. To
connect a primary detector first, see the [Kentik](kentik.md) custom webhook
recipe or the [Wanguard 9](wanguard.md) signed webhook recipe.

**Example only:** the payloads below are API examples exercised against a
dry-run controller; no third-party telemetry product or delivery was tested.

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

Apply the change under **Settings → Detectors → Configuration** in the dashboard, or
through the API, which takes JSON. The API needs an admin API token in
`PREFIXD_TOKEN`; `-H @<(...)` (bash) keeps it off the command line. Export the
token and controller URL for `prefixdctl` and the Python example. Fetch the
running configuration with its `revision`:

```bash
export PREFIXD_API=https://prefixd.example.com PREFIXD_TOKEN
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

The validator rejects:

- `mode: corroborating` with an empty `match_dimensions`.
- `mode: primary` (or omitted) with a non-empty `match_dimensions`.
- `reports_end: true` on a corroborating source. A corroborator has no end action;
  leave it out.

---

## 2. Emit a signal

Corroborators POST to a different endpoint from primary events, with an
ingest token bound to the corroborating source:

```bash
(set -C; umask 077; prefixdctl tokens create --name router-cpu-iad1 --scope ingest --source router-cpu > router-cpu.token)
```

`set -C` keeps an existing file, which may hold a working token. If the command
fails, remove the file only if it is empty, then retry. Use that token for the
corroborator route; an Operator token or an Operator session gets `403`.

```bash
export ROUTER_CPU_TOKEN="$(cat router-cpu.token)"
printf 'header = "Authorization: Bearer %s"\n' "$ROUTER_CPU_TOKEN" |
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

Use the `router-cpu` token file; an Operator token or Operator session gets `403`.

```bash
env -u PREFIXD_TOKEN -u PREFIXD_SESSION_COOKIE PREFIXD_TOKEN_FILE=router-cpu.token \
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
TOKEN = os.environ["ROUTER_CPU_TOKEN"]  # ingest token bound to router-cpu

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

- Dashboard ▸ Settings ▸ Detectors ▸ Signals — shows incoming signals.
- Dashboard ▸ Attacks ▸ *<group>* — contributing events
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
  groups for any attack type in the matching dimensions. A value restricts it
  to that vector:

  | Signal `vector` | Matches |
  |---|---|
  | omitted or null | any open group in the declared dimensions |
  | `udp_flood`, `udp_amplification`, `syn_flood`, `ack_flood`, `icmp_flood` or `unknown` | groups with that vector |
  | any other string | no group; primary events only carry prefixd vectors |

- **No end action.** A corroborator only strengthens an open group; it cannot
  ban, unban or report an attack end, and `reports_end: true` is refused for
  it. Cached signals expire after `window_seconds`; a group still needs a
  primary event. If the primary source stops reporting without an end, its
  rule ends at its playbook TTL and any open-attack state follows that
  source's own `reports_end` setting.
- **Per-source weight still governs derived confidence.** Set a
  conservative weight (e.g. 0.3–0.5) so a single corroborator can't
  single-handedly cross a threshold that should require a targeted
  primary event.

## 7. Known limits

All five PR B follow-ups from the ADR 021 review shipped in v0.17.0.
A few residual operator notes:

- **Only a primary event can trigger mitigation.** A late corroborator
  can set `corroboration_met` to true. You can see that immediately on
  `GET /v1/signal-groups/{id}` and on the dashboard. The next matching
  primary event can use that pass only if the playbook and correlation
  policy have not changed. Otherwise the group must qualify again.
  Do not retry a primary event that returned `awaiting_corroboration`.
  If the outcome was saved, `/v1/events` returns `409` for the same source
  and event ID. If the write failed, the ban can be evaluated again.
  A later primary event has its own response and outcome.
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
