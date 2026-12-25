# Features

Implemented capabilities and operational limits. rustbgpd is the preferred
speaker integration and GoBGP remains selectable. For current build requirements,
backend selection and deployment defaults, use the
[speaker reference](docs/reference/speaker-backends.md) and
[quickstart](docs/tutorials/quickstart.md).

---

## Signal Ingestion

### HTTP Event API

- `POST /v1/events` accepts attack signals from any detector
- `POST /v1/events/batch` accepts up to 100 events per request with partial success semantics (202/207)
- Unified ban/unban: `action` field supports `"ban"` (default) or `"unban"`
- Schema: required timestamp, source, victim IP and vector; optional traffic,
  confidence and destination ports; automatic policy derives protocol from vector
- Deduplication: repeated source/external ban IDs return a conflict; a distinct
  event for an existing canonical owner can extend that mitigation's TTL
- Rate-limited: per-class, per-client HTTP token buckets for ingest, signals,
  mutation, read and auth requests, sized by `http.rate_limit` (100/s, burst
  500 defaults); health, readiness and metrics requests are exempt
- `raw_details`: JSONB field for storing forensic data from detectors
- Error responses carry a required snake_case `code` and optional `details`,
  including boundary rejections ([ADR 040](docs/adr/040-api-error-codes.md))

### Supported Detectors

Available ingestion paths (payloads must satisfy the selected adapter and authentication):

- **FastNetMon Community** - Notify script integration ([setup guide](docs/how-to/detectors/fastnetmon.md))
- **FastNetMon** (native webhook) - `POST /v1/signals/fastnetmon` accepts FastNetMon's JSON payload directly, classifies vector from traffic breakdown, reports reflector source ports from `packet_dump_detailed` as `udp_amplification`, configurable confidence mapping
- **Prometheus/Alertmanager** - `POST /v1/signals/alertmanager` accepts Alertmanager v4 and Grafana alerting v1 webhook payloads, requires `labels.victim_ip` and `labels.vector` for attack reports, maps annotations such as `top_src_ports` to event fields, handles batched alerts with per-alert results
- **Generic webhook adapter** - `POST /v1/signals/webhook/{name}` for detectors without a native adapter. Configured per-adapter in `correlation.yaml` with JSONPath field mappings, HMAC-SHA256 / bearer / none authentication, optional array batching via `root_path`, vector normalization, and confidence scaling. See ADR 020 and [docs/how-to/detectors/generic-webhook.md](docs/how-to/detectors/generic-webhook.md).
- **Corroborating signals** - `POST /v1/signals/corroborator` for coarse telemetry (router CPU, per-PoP interface utilization, customer NetFlow). Sources configured with `mode: corroborating` strengthen open signal groups without ever triggering mitigations on their own. See [ADR 021](docs/adr/021-corroborating-signals.md).
- **Custom scripts** - Simple curl calls to `POST /v1/events`

### Event Schema

```json
{
  "event_id": "stable-hash-for-idempotency",
  "timestamp": "2026-10-18T00:00:00Z",
  "source": "fastnetmon",
  "victim_ip": "203.0.113.10",
  "vector": "udp_flood",
  "bps": 1200000000,
  "pps": 800000,
  "confidence": 0.95,
  "top_dst_ports": [53, 123],
  "action": "ban",
  "raw_details": {"direction": "incoming"}
}
```

### Unban Flow

An unban matches the original source and external event ID. prefixd records
cleanup intent and retries deletion on the original speaker after uncertainty or
failure. See [withdrawal recovery](docs/reference/speaker-backends.md#withdrawal-recovery).

---

## Policy Engine

### YAML Playbooks

Define per-vector response policies:

```yaml
playbooks:
  - name: udp_flood
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 10000000  # 10 Mbps policy rate
        ttl_seconds: 120
```

### Current Policy Execution

- The first matching playbook in file order supplies its initial action and TTL.
- Playbooks can match on detector source, inventory customer and service, and
  minimum attack size (`min_pps`, `min_bps`).
- Optional multi-signal correlation applies source-count and confidence gates.
- A distinct event for the same canonical rule extends its existing owner.
- Automatic escalation is not implemented.

### Port Handling

Policy uses equality matches, not port exclusions. For UDP/TCP floods, nonempty
event ports are intersected with the service's `allowed_ports` when configured.
Disjoint nonempty lists are rejected with `422` / `no_allowed_ports` before
mitigation creation or owner TTL extension. Missing event ports are never filled
from `allowed_ports`. A detector discard of a whole TCP or UDP protocol, with no
destination port, source port, source prefix, fragment, packet-length or TCP
flag match, is refused with `422` / `destination_ports_required`. A host
`udp_amplification` discard can match reflector source ports without destination
ports; a detector prefix discard still needs a destination port
(`prefix_match_requires_ports`). Police can use a protocol-only match, which for
a detector prefix rule means UDP only. The adapters do not encode a rule such
as "UDP except port 53".

### Supported Attack Vectors

| Vector | Automatic protocol |
| --- | --- |
| `udp_flood` | UDP (17) |
| `udp_amplification` | UDP (17), with reflector source ports from the event; playbook `rules` narrow it by source port, fragment and length |
| `syn_flood`, `ack_flood` | TCP (6) |
| `icmp_flood` | ICMP (1) for IPv4, ICMPv6 (58) for IPv6 |
| `unknown` | No protocol constraint |

The selected playbook determines the action; a vector name does not imply a
built-in response. Detector-specific vector names need adapter normalization.

### Amplification-Aware Matches

[ADR 028](docs/adr/028-amplification-matches.md) narrows a reflection attack
to the abused service instead of all UDP to the victim:

- **Source ports** - An equality list of UDP source ports, such as 123 (NTP)
  and 389 (CLDAP). `from_event` takes the detector's ports intersected with a
  configurable reflector-port library.
- **Non-first fragments** - The fragment tail that port rules cannot match.
  Needs `guardrails.allow_fragment_match`.
- **Packet length** - One inclusive range, only together with source ports.
  Needs `guardrails.allow_packet_length_match`.
- **Multi-rule steps** - A `udp_amplification` playbook step emits several
  single-rule mitigations, each admitted, extended and withdrawn on its own.
- **Manual rules** - `POST /v1/mitigations` and the dashboard's Rule form take
  the same fields, with the same invariants and guardrails.
- **Visibility** - The dashboard, API, WebSocket messages and `prefixdctl`
  show each rule's source ports, fragment and packet-length matches.

Both bundled speakers encode all three components. Router support varies.
FRR 10.7.1 is qualified in the control plane only, and accepts at most five
values per component; see the
[FRR amplification receipt](docs/reference/qualification/amplification-frr-2026-10-19.md).

---

## Guardrails

Safety limits that prevent accidental broad impact.

### Prefix Restrictions

- **/32 only (IPv4)** - No broader prefixes allowed by default
- **/128 only (IPv6)** - Host-only by default
- **Manual destination CIDRs** - Deliberately relaxed existing prefix bounds
  allow one owned subnet for discard/police. Host bits, partial/conflicting
  ownership and any safelist overlap are refused. RTBH stays host-only; no
  per-address rule expansion
- **Detector prefix events** - Opt-in `allow_detector_prefix` plus an exact
  `source` label allowlist (a filter, not authentication) lets a detector
  submit one covering CIDR. A prefix discard needs an L4 port; a `udp_flood`
  prefix police rule may be protocol-only as an owner-approved exception.
  Whole-prefix ownership, safelist, prefix bounds and a separate per-customer
  detector prefix quota still apply. Prefixd does not aggregate host events or infer the prefix.
  FastNetMon Advanced total-hostgroup alerts with one network map to these events.
- **Safelist protection** - Any overlap protects infrastructure, including hosts inside a broader destination

### TTL Enforcement

- **Mandatory TTL** - Every mitigation must have an expiration
- **Min/max bounds** - Configurable `min_ttl_seconds` and `max_ttl_seconds`
- **Auto-expiry** - The running reconciliation loop requests withdrawal and
  retries failed cleanup. For rustbgpd, the shipped config sets
  `bgp.rustbgpd.leased_flowspec: true`, so new enforced FlowSpec rules are leased
  and the speaker withdraws them within one lease after renewal stops. The opt-in
  `blackhole.leased` setting leases new enforced blackhole routes the same way;
  it is off in the shipped config. GoBGP has no lease, and existing unleased
  rules on either speaker still require the running controller.

### Quotas

- **Per-customer limit** - Max active mitigations per customer (default 20)
- **Per-POP limit** - Max active mitigations per POP (default 200)
- **Global limit** - Hard cap across all mitigations (default 500)
- **Creation rate** - Max new mitigations per minute per POP (default 30)
- **Detector prefix budget** - Separate per-customer default of 5 for detector
  prefix rules

### Port Limits

- **Max ports per rule** - `guardrails.max_ports`, default 5 per port list (router memory protection; FRR accepts at most 5)
- **Port matching** - Lists of discrete destination- and source-port equalities, not ranges

### Example Configuration

```yaml
timers:
  min_ttl_seconds: 60
  max_ttl_seconds: 3600

guardrails:
  require_ttl: true
  dst_prefix_maxlen: 32      # /32 only for IPv4
  dst_prefix_maxlen_v6: 128  # /128 only for IPv6
  max_ports: 5

quotas:
  max_active_per_customer: 20
  max_active_per_pop: 200
  max_active_global: 500
  max_new_per_minute: 30
```

The `quotas` values are the shipped `configs/prefixd.yaml` values and the code
defaults. Detector prefix rules use the separate
`max_active_prefix_per_customer` default of 5.

---

## BGP FlowSpec

### Selectable Speakers

rustbgpd is preferred (0.88.0 or later); GoBGP remains supported and selectable
through configuration. Both use the same policy and lifecycle logic and support
IPv4 and IPv6 FlowSpec with discard or policing. Exact build, selection,
transport and observation details are in the
[backend reference](docs/reference/speaker-backends.md).

Rules match a destination host by default, or a guarded manual destination
CIDR with explicit prefix-bound opt-in, optional protocol and discrete
destination-port equalities, with source-port, fragment and packet-length
components for amplification. Manual rules may also select a same-family source
CIDR behind `guardrails.allow_src_prefix_match`, and a TCP flags match such as
SYN without ACK on TCP rules behind `guardrails.allow_tcp_flags_match`. Policy
rates use bits/sec; adapters convert wire units. Automatic ICMP maps to protocol 1 for IPv4 and 58
for IPv6; manual requests use `icmp` or `icmpv6` for the matching family.

Saved intent, successful speaker acceptance and local read-back do not prove
router forwarding. The [backend checks](docs/reference/speaker-backends.md#readable-backend-qualification)
cover their stated RPC, restart and peer-receipt scope. Historical GoBGP-backed
router reports retain their original scope in the [vendor matrix](docs/reference/vendors.md).
ExaBGP and other production adapters remain planned.

### FlowSpec NLRI Fuzz Testing

- **proptest** — Property-based tests covering prefix parsing with arbitrary strings, NLRI v4/v6 build+decode roundtrip, full path roundtrip preserving nlri_hash, and action type roundtrip. Runs in CI with `cargo test`.
- **cargo-fuzz** — libFuzzer targets (`fuzz_prefix_parse`, `fuzz_nlri_decode`) for continuous offline fuzzing. Run with `cargo +nightly fuzz run <target>`.

---

## Blackhole Host Routes

### Manual Blackholes

An Admin can request a remotely triggered blackhole (RTBH) host route for an
owned victim from the dashboard or `POST /v1/mitigations` with
`"action": "blackhole"` ([ADR 027](docs/adr/027-blackhole-mitigations.md)). It
drops all traffic to the victim. Current limits:

- **Unleased unless `blackhole.leased`.** Without the lease, a manual
  blackhole stays on the speaker if prefixd stops, until prefixd returns and
  expires it or an Admin deletes it on the speaker. With
  [leased blackholes](docs/reference/configuration.md#leased-blackholes) on
  rustbgpd, the speaker removes it within one lease.
- **rustbgpd only.** GoBGP has no blackhole capability, and startup refuses
  `blackhole.enabled` without it or with an empty safelist.
- **Admin and typed confirmation.** Operators and operator or ingest tokens get `403`; the
  victim IP must be typed twice and match exactly.
- **Stricter guardrails.** IPv4 `/32` or IPv6 `/128` only, a TTL capped at
  `blackhole.max_ttl_seconds` (3600 s by default), separate quotas, victim
  checks and a safelist recheck before every add.
- **Router qualification: FRR and virtual Juniper.** prefixd records the route
  and the speaker's acceptance. Whether a router drops the traffic depends on
  its RTBH import policy. FRR 10.7.1 is qualified in the control plane and FIB
  ([receipt](docs/reference/qualification/blackhole-frr-2026-10-19.md)), and
  vJunos-router 25.4R1.12 has virtual-router receipts for FlowSpec and blackhole
  discard routes, including one driven through prefixd
  ([import recipe](docs/reference/qualification/junos-import-recipe-2026-12-20.md),
  [end to end](docs/reference/qualification/junos-end-to-end-2026-12-20.md)).
  Hardware, TCAM, scale and other Junos releases are unproven.

Blackholes are listed, shown and withdrawn by the existing dashboard views,
withdrawal endpoints and `prefixdctl mitigations` commands. See the
[manual blackhole API](docs/reference/api.md#manual-blackhole) and
[configuration](docs/reference/configuration.md#blackhole).

### Detector Blackholes

A playbook step with `action: blackhole` turns a detector ban, such as a
FastNetMon Community ban, into a blackhole for the victim
([FastNetMon guide](docs/how-to/detectors/fastnetmon.md#blackholes-rtbh)).

- **Source allowlist.** Only events whose `source` is listed in
  `blackhole.detector_sources` reach a blackhole step; others get `422`. The
  source is the one the caller's ingest token is bound to, so an Operator
  never reaches a detector blackhole.
- **Same guardrails as manual blackholes.** Ownership, safelist, quotas and the
  TTL cap apply. A repeated ban extends the blackhole to at most
  `blackhole.max_ttl_seconds` from now, and the FastNetMon unban withdraws it.
- **Dry-run first.** In dry-run mode a detector blackhole is recorded and
  audited and sends nothing.
- **Leased.** With `blackhole.leased` on rustbgpd, enforced
  detector blackholes are added under the controller's owner-scoped injection
  lease and renewed by a separate task. If prefixd stops while rustbgpd keeps
  running, the speaker removes them within one lease (60 s by default). A
  speaker restart or lost lease triggers a full re-add. Health detail reports
  the lease state and last renewal.
- **Enforced without the injection lease.** Without `blackhole.leased`,
  enforced detector blackholes run unleased. They are refused unless
  `blackhole.detector_sources` is nonempty, and startup logs a warning,
  health detail reports `speaker.detector_unleased: true` and
  `prefixd_blackhole_detector_unleased` is `1`.
- **Remaining gap when unleased.** If prefixd is down for a long time while
  rustbgpd keeps running, unleased detector blackholes stay announced until
  prefixd returns or an operator withdraws them. On return, reconciliation expires overdue
  blackholes and deletes routes that exactly match blackholes that already
  ended, audited as `orphaned after controller downtime`; unknown routes are
  only reported. The shipped
  [availability alerts](docs/how-to/grafana.md#availability-alerts) page when
  prefixd is down, has no active controller, or was holding blackholes when it
  stopped.
- **Export evidence.** With rustbgpd, each reconciliation pass reads which
  Established peers have each active blackhole or FlowSpec rule in their
  Adj-RIB-Out, and why others are withheld or pending. Mitigation detail,
  health detail, separate per-kind metrics and the dashboard show it.
  `PrefixdBlackholeNotExported` remains blackhole-only and fires when a
  blackhole reaches no peer, for example through an export-policy denial. Committed export is not router enforcement. See
  [export evidence](docs/reference/speaker-backends.md#export-evidence).

---

## Scrubber Diversion

An Admin can divert one owned host's traffic to a configured scrubber with a
guarded FlowSpec redirect ([ADR 030](docs/adr/030-scrubber-diversion.md)). It
is disabled by default and requires rustbgpd 0.88.0 or later (the controller
minimum):

- **Configured profiles only.** A request names a profile, never a target. Each
  profile freezes its targets, router peers, policy binding and revision into
  every admission, and uses its own speaker lease owner.
- **Fresh readiness and explicit re-arm.** An authenticated monitor must attest
  readiness every few seconds; any failure latches the profile and drains its
  diversions until an Admin re-arms it.
- **Symmetric return leg.** A global IP-target profile can add a `return_leg`.
  For TCP, the controller derives a destination-less rule for the victim's
  responses, tagged with an export community, and admits, renews and withdraws
  both legs together.
- **Forwarding is not qualified.** prefixd confirms local speaker intent and
  per-peer export. Router installation, forwarding and the clean return path
  remain the operator's qualification.

See the [operator workflow](docs/how-to/scrubber-diversion.md).

---

## VPN FlowSpec

Opt-in VPNv4 and VPNv6 FlowSpec scopes
([ADR 032](docs/adr/032-vpn-flowspec-scope.md)) select an RD and scope route
targets for a mitigation. Global FlowSpec stays the default until
`bgp.vpn_scopes` is configured:

- **rustbgpd only (0.88.0 is the minimum).** Both VPN families are supported.
  GoBGP refuses VPN requests before
  any RPC, and no refused VPN operation falls back to global FlowSpec.
- **Frozen scope identity.** Admission snapshots the scope name, family, exact
  RD and RTs, which withdrawal, retries and recovery keep. An optional
  per-family `default_scope` applies to automatic mitigations; detectors cannot
  supply RD or RT selectors.
- **Actions.** Discard, police and manual destination DSCP marking (0–63).
  Source-only discard and police need `allow_source_only` on the scope, an
  Admin to create them and an explicit destination-any confirmation.
- **Scrubber diversion.** A scrubber profile can name a scope for guarded
  target-IP diversion, or use a configured `redirect_route_target` for
  redirect-to-VRF, kept separate from the scope RTs.
- **Evidence boundary.** prefixd confirms local intent, speaker acceptance and
  software-peer receipt. VRF import, router installation, packet marking and
  forwarding remain platform qualification.

See [VPN FlowSpec](docs/how-to/vpn-flowspec.md) and the
[speaker reference](docs/reference/speaker-backends.md#scoped-vpn-flowspec).

---

## Reconciliation

### Automatic State Management

Reconciliation runs at startup and at the configured interval. It retries pending
withdrawals and TTL cleanup, repairs missing eligible rules after a complete
successful local read, and repairs supported action differences under the
single-controller, exclusive-target contract. Unknown rules are preserved; a
failed read is not an empty RIB. See the
[backend reference](docs/reference/speaker-backends.md#rule-and-reconciliation-semantics).

### TTL and Recovery Limits

- The running controller requests expiry withdrawal for every rule and retries
  failed cleanup. A separate speaker can retain unleased rules past their
  deadline while prefixd is down.
- **rustbgpd:** the shipped config sets `bgp.rustbgpd.leased_flowspec: true`;
  new enforced FlowSpec rules carry the controller's owner-scoped lease. Opt-in
  `blackhole.leased` leases new enforced blackhole routes the same way.
  rustbgpd withdraws leased rules and routes within one lease after renewal
  stops, plus its RIB queue lag. Existing unleased rules stay unleased until
  withdrawn or expired. This is speaker lease behavior, not router forwarding
  enforcement.
- **GoBGP:** GoBGP has no TTL lease. Every GoBGP rule requires the running
  controller to withdraw it, and a separate GoBGP speaker can retain rules past
  their deadline while prefixd is down.
- Lost local intent can be repaired after speaker restart; no fixed recovery
  time is promised.
- Dry-run cannot acknowledge deletion of previously enforced rules.

### WebSocket Notifications

Messages use snake_case `type` values:

- `mitigation_created` / `mitigation_updated`: desired mitigation state changed
- `mitigation_expired` / `mitigation_withdrawn`: terminal cleanup completed locally
- `event_ingested`: defined event-result shape; ingestion does not currently broadcast it
- `resync_required`: the client fell behind and must refresh

The feed is a notification channel, not a durable delivery log or enforcement
acknowledgement. See [WebSocket API](docs/reference/api.md#websocket).

---

## Multi-Signal Correlation

Combine weak signals from multiple detectors into high-confidence mitigation decisions. Example: FastNetMon reports a UDP flood at 0.6 confidence + Alertmanager fires a bandwidth alert = corroborated high-confidence mitigation.

### Signal Groups

Events targeting the same (victim_ip, vector) within a time window are grouped into a **signal group**. Each group tracks:

- Contributing events from multiple sources
- Derived confidence (weighted by source reliability)
- Corroboration status (whether the `min_sources` threshold is met)
- Source breakdown with per-source confidence and weight

### Corroboration Model

- **min_sources** - Minimum number of distinct sources required before mitigation triggers (default: 1 for backward compatibility)
- **confidence_threshold** - Minimum derived confidence to trigger mitigation
- **Per-playbook overrides** - Different thresholds per attack vector
- **Time-windowed** - Signal groups expire after `window_seconds` if corroboration is not met

### Source Weighting

Each detection source is assigned a weight reflecting its reliability:

```yaml
correlation:
  enabled: true
  window_seconds: 120
  min_sources: 2
  confidence_threshold: 0.7
  sources:
    fastnetmon:
      weight: 1.0
      type: detector
    alertmanager:
      weight: 0.8
      type: alert
  default_weight: 0.5
```

### Explainability

Every correlated mitigation includes a `correlation` field explaining the decision:

- Signal group ID and contributing sources
- Per-source confidence and weight
- Whether corroboration was met
- Human-readable explanation string

### Signal Groups API

- `GET /v1/signal-groups` - List groups with cursor pagination, status/vector/date filters
- `GET /v1/signal-groups/{id}` - Detail with contributing events, source weights, and confidence
- `GET /v1/config/correlation` - Current correlation config (secrets redacted)
- `PUT /v1/config/correlation` - Update config (admin only, validates, writes YAML, hot-reloads)

### Correlation Dashboard

- **Detectors** - One line per detector: its last report, how many reports in 24 hours, its weight in words, and whether it reports outgoing attacks. Tells a detector without reports from one that reports without being set up
- **When detectors agree** - The common settings in one sentence, with the playbooks that have their own
- **Attacks** - Signal groups with status, detectors, confidence and the time that is left for more reports, filtered by the server
- **Settings of a detector** - Role, weight and webhook, with a review before each save
- **One attack** - What it still needs or why it got its rule, and what each report adds to the confidence
- **Mitigation detail integration** - Correlation context section on mitigated IPs

---

## Inventory

### Customer/IP Mapping

Map IPs to customers and services for context-aware policy:

```yaml
customers:
  - customer_id: acme
    name: "ACME Corporation"
    prefixes:
      - "203.0.113.0/24"
      - "2001:db8:100::/48"
    services:
      - service_id: dns
        name: "DNS Servers"
        assets:
          - ip: "203.0.113.10"
          - ip: "2001:db8:100::53"
        allowed_ports:
          udp: [53]
          tcp: [53]
      - service_id: web
        name: "Web Servers"
        assets:
          - ip: "203.0.113.20"
        allowed_ports:
          tcp: [80, 443]
```

### Context-Aware Mitigation

- **Service ports** - Participate in the equality-port selection described above
- **Service context** - Customer/service identifiers, names and port selection
- **Customer quotas** - Per-customer mitigation limits

### Hot Reload

- `prefixdctl reload` or `POST /v1/config/reload`
- Inventory, playbooks, correlation and alerting can reload without restart
- Reload preserves existing mitigation intent; it does not change the running
  POP, speaker target, main settings or controller mode

---

## Alerting / Webhooks

Push notifications to external systems on mitigation lifecycle events.

### Supported Destinations

| Destination | Format | Notes |
|---|---|---|
| **Slack** | Block Kit (header + sections + fields) | Incoming webhook URL |
| **Discord** | Rich embeds (title, color, fields, footer) | Webhook URL |
| **Microsoft Teams** | Adaptive Card via Power Automate webhook | Post-connector-deprecation format |
| **Telegram** | Bot API `sendMessage` with HTML formatting | Bot token + chat_id |
| **PagerDuty** | Events API v2 | Auto-resolve on withdraw/expire via dedup_key |
| **OpsGenie** | Alert API v2 | US and EU region support |
| **Generic Webhook** | Raw JSON payload | Optional HMAC-SHA256 signing (`X-Prefixd-Signature`) |

### Alert Event Formats

| Event Type | Severity | Trigger |
|---|---|---|
| `mitigation.created` | Warning | New desired mitigation persisted |
| `mitigation.withdrawn` | Info | Manual or detector-driven cleanup completed locally |
| `mitigation.expired` | Info | TTL cleanup completed locally |

Creation alerts do not confirm enforcement. In dry-run, lifecycle notifications
describe local simulation, not a speaker mutation.

### Configuration

Use the [notification configuration reference](docs/reference/api.md#update-alerting-config) and the
administrator config API for destination settings, secrets and event filters.

### Design

- **Best-effort delivery** — Background tasks with bounded concurrency; no durable outbox
- **Retry with backoff** — Bounded retries per destination
- **Multiple destinations** — Multiple instances of same type supported (e.g., two Slack channels)
- **Event filtering** — Only send alerts for configured event types (default: all)
- **Secret redaction** — `GET /v1/config/alerting` never exposes webhook URLs or tokens
- **Test endpoint** — Administrator-only `POST /v1/config/alerting/test`

---

## Dashboard

### Next.js Web UI

Open **Preferences** from the operator menu or the gear button to choose the
display timezone. UTC is the default. This setting is saved in this browser
across accounts; it is not an account setting. Absolute times, chart labels and
tooltips use the selected zone, with UTC offsets to distinguish repeated DST
hours. API timestamps, CSV/incident reports, relative durations, expiry and
notification quiet hours remain unchanged; quiet hours use UTC.

Real-time visibility into mitigation state:

- **Overview** - Active mitigations, BGP session status, quota usage, 24h activity chart
- **Mitigations** - List with filtering, sorting, pagination, inline withdraw, bulk withdraw (multi-select), CSV export
- **Mitigate Now** - Operator shortcut (`n`, command palette action) to the manual FlowSpec rule form, prefilled with the protocol, action, rate and TTL of the first general playbook for a chosen attack vector (playbooks limited to a source, customer, service or attack size are skipped); it creates a manual mitigation audited under the operator's account
- **Rule** - Operator form for one manual FlowSpec rule, including source prefix, source ports, non-first fragments and packet length, with client checks that name the guardrail
- **Reports** - Every stored detector report with its outcome and reason, incoming and outgoing rates, filters in the page address and CSV export
- **One address** - The reports and rules of one address in one list, with customer context and incident report generation
- **Outgoing attacks** - Your own addresses that sent attacks in the last 7, 30 or 90 days, with their customer, how often and how much, and for each address a text for the customer and a CSV ([guide](docs/how-to/outgoing-attacks.md))
- **Scrubbers** - What is diverted now and what happens next, readiness and arm state in words, re-arm, manual diversion preview, creation and withdrawal with a required reason (Admin for changes)
- **Changes** - The audit log in plain words, filtered by the server, with every recorded detail and CSV export (Operator)
- **Incident Reports** - Generate markdown reports from the pages of a rule or of one address (`GET /v1/reports/incident`). Summary, timeline, peak traffic, audit trail. Copy to clipboard or download .md
- **Config** - Settings viewer, playbook editor (form + YAML), alerting editor, hot-reload controls. The YAML view edits `rules` steps losslessly; the form shows them read-only and keeps them unchanged. A save is refused if someone else changed the configuration since you opened it; the newer version is shown beside your draft, which you can copy before loading it. Test a report against the draft or the loaded playbooks before saving. An observing playbook shows what it would have done with stored reports
- **Customers** - Whose an address or a prefix is, and each customer's prefixes, services, active rules and last reports. Read-only, with a reload button for `inventory.yaml`
- **Protected addresses** - The safelist: whether an address is on it and by which entry, adding with the live rules that it withdraws, removal (Admin for changes)
- **Admin** - User management, system health, running settings and the FlowSpec rules on the speaker (tabbed layout)
- **Embedded Charts** - 24h area chart on overview (PostgreSQL-backed timeseries with gap-filling)
- **Linked history** - The details of a report, rule, attack or change link to the history of their address
- **Light/dark mode** - Theme toggle with system preference detection
- **Keyboard shortcuts** - `g o/m/e/i/h/a/c` navigation, `n` mitigate, `Cmd+K` palette, `?` help
- **Command palette** - Quick navigation and search (`Cmd+K`)

### Authentication

- **Session-based** - Login with username/password, or through one OpenID Connect
  issuer with roles from directory groups ([setup guide](docs/how-to/oidc.md))
- **Secure cookies** - HttpOnly, SameSite=Lax, Secure by default (`http.secure_cookies: false` for plain-HTTP access)
- **Session expiry** - PostgreSQL-backed inactivity expiry; directory sessions
  have a fixed end time

### Real-Time Updates

- **WebSocket connection** - `/v1/ws/feed`
- **Live refresh** - WebSocket messages invalidate cached API state; periodic refresh remains
- **Connection status** - Visual indicator in UI
- **Automatic reconnection** - Bounded linear backoff with jitter on disconnect

---

## CLI Tool

### prefixdctl

The CLI reads status, peers, the speaker's local FlowSpec routes and a read-only
FlowSpec bring-up report (`prefixdctl doctor`); previews, creates, lists,
inspects, extends and withdraws mitigations, including manual VPN rules; lists
events, the audit log and signal groups, one page at a time or in full; tests a
sample ban against the loaded playbooks or a draft; manages
the safelist; inspects and re-arms scrubber profiles and manages
manual diversions; reloads configuration; lists applied migrations; and sends
corroborating signals. JSON and table output are available. The operator and
migration commands use direct database access. See the [CLI reference](docs/reference/cli.md)
for commands and mode-specific authentication.

---

## Authentication & Authorization

### Auth Modes

| Mode | Use Case | Configuration |
|------|----------|---------------|
| `none` | Development/testing | `http.auth.mode: none` |
| `credentials` | Dashboard login and API tokens | `http.auth.mode: credentials` with operators and API tokens |
| `mtls` | Machine-to-machine | `http.auth.mode: mtls` + TLS client certs |

### Mode-Aware Model

- **Credentials mode** - Session cookies and named, hashed, revocable API
  tokens with `ingest`, `operator` or `admin` scope and optional POP binding; a
  Bearer request is authenticated by its token alone
- **mTLS mode** - Native TLS client verification is required; accepted clients
  currently receive administrative API privileges, not per-certificate roles
- **WebSocket feed** - Requires a browser session unless auth is disabled;
  an API token alone is not a WebSocket login

### Role-Based Access Control

| Role | Dashboard | Mitigations | Withdraw | Scrubbers | Safelist | Users | Config |
|------|-----------|-------------|----------|-----------|----------|-------|--------|
| `viewer` | Read | Read | No | Read | Read | No | No |
| `operator` | Read | Read | Yes | Read | Read | No | No |
| `admin` | Read | Read | Yes | Full | Full | Full | Full |

**Permission hierarchy:** `admin > operator > viewer`

Creating a [manual blackhole](#manual-blackholes) requires `admin`: an Admin
session or an `admin` API token. `operator` tokens and Operator sessions get 403.

Account administration and self-service password changes are described in the
[operator API](docs/reference/api.md#operators-admin-only).

### Security Features

- **Argon2 password hashing** - Memory-hard, resistant to GPU attacks
- **Session storage** - PostgreSQL-backed, seven-day inactivity expiry; directory
  sessions last up to a fixed limit, 8 hours by default
- **CORS configuration** - Whitelist dashboard origins
- **Request size limits** - 1MB body limit
- **Rate limiting** - Per-class, per-client HTTP token buckets (ingest, signals,
  mutation, read and auth; IPv4 client or IPv6 /64), plus per-username
  login-attempt throttling

---

## Observability

### Prometheus Metrics

Exposed at `/metrics` on the private API listener: mitigation lifecycle/status,
events, speaker RPC outcomes, peer observation, guardrails, HTTP requests,
reconciliation, database and alerting metrics. Exact metric names and labels live in
[the definitions](src/observability/metrics.rs) and
[metrics reference](docs/reference/api.md#metrics).

Active gauges count database status and can include expired intent or pending
cleanup until terminal transition. Successful announcement counters acknowledge
local RPCs, not router enforcement. Unsupported or failed peer observations must
not be interpreted as confirmed absence. Announcement and session series identify
the selected backend. A bounded capability gauge reports observation, injection,
lease and match support, not whether a lease is live. See the
[speaker series](docs/reference/api.md#speaker-series) for labels and retained
peer observation semantics.

### Request Correlation IDs

Requests use an `x-request-id` header. Client-provided IDs are preserved;
otherwise a UUID is generated. The ID is:
- Echoed in the response header
- Added to the tracing span for log correlation
- Forwarded through nginx

### Structured Logging

JSON format for log aggregation:

```json
{
  "timestamp": "2026-01-18T10:30:00Z",
  "level": "info",
  "target": "prefixd::api::handlers",
  "message": "mitigation created",
  "mitigation_id": "abc123",
  "customer_id": "acme",
  "dst_prefix": "203.0.113.10/32",
  "action": "police",
  "ttl_seconds": 120
}
```

### Audit Log

The audit API exposes actor, action, target and details. Completed withdrawals
retain their original actor, reason and operation ID; uncertain cleanup stays
pending. See the [audit API](docs/reference/api.md#audit-log).

### Health Endpoints

| Endpoint | Access | Meaning |
| --- | --- | --- |
| `GET /v1/health` | Public | Lightweight liveness, package version and auth mode |
| `GET /v1/ready` | Public | `200` only while this controller holds its POP's fence and is not draining; use for load balancers and detector routing |
| `GET /v1/health/detail` | Mode-aware authentication | Controller uptime, database/status counts, selected backend/capabilities, peer observation and separate daemon metadata |
| `GET /v1/doctor` | Mode-aware authentication (Viewer or higher for this POP) | Read-only FlowSpec bring-up report: controller, lease, speaker, peer scope and negotiation, inventory and export evidence; a pass proves neither router receipt nor enforcement |

Top-level uptime belongs to the controller. `speaker.daemon` separately reports
observed rustbgpd version, process uptime, readiness and observation time; GoBGP
process metadata is explicitly unsupported. Health does not confirm forwarding.
See the [health reference](docs/reference/api.md#operational-endpoints).

---

## Multi-POP Support

### Shared Database Model

Multiple prefixd instances share PostgreSQL:

- Each instance filters by its `pop` field
- Cross-POP visibility via `?pop=all` queries
- `/v1/stats` aggregates across all POPs
- `/v1/pops` lists known POPs

### Example Deployment

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  prefixd    │     │  prefixd    │     │  prefixd    │
│  (iad1)     │     │  (fra1)     │     │  (sin1)     │
└──────┬──────┘     └──────┬──────┘     └──────┬──────┘
       │                   │                   │
       └───────────────────┼───────────────────┘
                           │
                    ┌──────┴──────┐
                    │  PostgreSQL │
                    │   (shared)  │
                    └─────────────┘
```

Each POP binds to one registered backend/endpoint/namespace target, with a
separate speaker and one controller. Global visibility does not authorize
cross-POP mutations. Database loss prevents state-dependent operations; the
independent speaker may retain existing routes, but the controller does not
continue safely without PostgreSQL.

Bindings are startup consistency checks, not interprocess fencing or DNS-alias
detection. Pending withdrawals retain their original speaker target. A separate
PostgreSQL advisory-lock fence keeps a second controller for the same POP and
target in standby when both share the database.

---

## Performance

[Historical benchmarks](docs/perf/benchmarks.md) retain their original test
scope. They do not establish current production capacity or recovery deadlines.
New performance claims need dated inputs and retained results.

---

## What's Not Included

prefixd is focused on FlowSpec policy automation. These are explicitly out of scope:

- **Inline packet scrubbing** - prefixd is control-plane only
- **L7/WAF analysis** - Focus is L3/L4 volumetric attacks
- **Detection algorithms** - Use existing detectors (FastNetMon, etc.)
- **Tbps-scale scrubbing** - Requires upstream/scrubber integration
- **Automatic source-prefix filtering** - Detectors and playbooks do not choose source prefixes from potentially spoofed traffic. Operators may create an explicit same-family source CIDR match on manual discard/police rules behind `guardrails.allow_src_prefix_match`; the destination remains a single victim host

See [ROADMAP](ROADMAP.md) for planned features.
