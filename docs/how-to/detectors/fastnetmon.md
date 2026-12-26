# FastNetMon Integration

This guide covers integrating FastNetMon with prefixd for automated FlowSpec or
guarded host-blackhole mitigation. The bundled notify script follows the
Community Edition notify interface. FastNetMon Advanced can also post its JSON
callback to the [native JSON endpoint](#native-json-endpoint), which also
maps Advanced total-hostgroup alerts to prefix events (see below).

To see the Community path work on one machine first, with no router, run the
[FastNetMon starter kit](../../tutorials/fastnetmon-starter.md). For the
generic webhook recipes, see [Kentik](kentik.md) (bearer) and
[Wanguard 9](wanguard.md) (signed).

## Tested versions

| FastNetMon Community | What was tested | Dated records |
| --- | --- | --- |
| 1.2.10 | Manual and detected bans and unbans through the notify script to rules in FRR, with source-bound tokens; the starter kit; the heartbeat counters | [2026-12-25](../../reference/qualification/fastnetmon-community-2026-12-25.md) |
| 1.2.9 | The same bans and unbans, without tokens; the starter kit | [2026-11-16](../../reference/qualification/fastnetmon-community-2026-11-16.md), [starter kit 2026-12-22](../../reference/qualification/fastnetmon-starter-2026-12-22.md) |

These runs used the official container image and synthetic traffic. They don't
show that a router enforces a rule, or how well FastNetMon detects real attacks.
CI repeats the notify path and the starter kit with the newest version above.
FastNetMon Advanced is tested only [with sample payloads](#interop-lane), not
against a live system.

## Carpet bombing and prefix events

FastNetMon **Advanced** can detect aggregate traffic for a total hostgroup. Its
total-hostgroup ban carries `alert_scope: "hostgroup"`, `hostgroup_name`,
`hostgroup_networks` and per-protocol counters in `attack_details`, with no
`ip`, packet samples or ports
([published format](https://github.com/FastNetMon/fastnetmon-json-schema)).
The [native JSON endpoint](#native-json-endpoint) maps that ban to one detector
prefix event ([ADR 033](../../adr/033-detector-prefix-mitigations.md)).
Detection and aggregation stay in FastNetMon; prefixd applies its ordinary
prefix admission checks.

The mapping is deliberately narrow:

- **Advanced total hostgroups only.** prefixd does not map per-network
  hostgroups until FastNetMon publishes their JSON format, and it refuses any
  `alert_scope` other than `host` or `hostgroup` with `400`. FastNetMon
  Community has no hostgroup alerts: its notify script stays host-only, and
  prefixd does not detect carpet bombing from Community host alerts.
- **One network per hostgroup.** A ban must list exactly one
  `hostgroup_networks` entry, written as a prefix. A ban with no network,
  several networks or a single address is refused with `400`; prefixd never
  picks one network out of several. For a hostgroup with several networks,
  configure one total hostgroup per network, or run a
  [shim](#prefix-events-from-a-shim) that posts one prefix event per network.
- **No ports and no amplification upgrade.** The payload has counters but no
  packet samples, so the vector never becomes `udp_amplification` and the rule
  has no source or destination port. Only a portless `udp_flood` prefix police
  playbook can install a rule. A prefix discard playbook, which needs a
  destination port, and TCP prefix police, which needs one too, install nothing
  and answer `accepted_no_playbook`; prefixd never widens them to a bare
  destination rule.
- **One writer per speaker.** prefixd owns the resulting FlowSpec rule. Do not
  also let FastNetMon announce BGP for the same speaker target; see
  [keep one writer per speaker target](#keep-one-writer-per-speaker-target).

| FastNetMon total-hostgroup field | prefixd event |
| --- | --- |
| `hostgroup_networks`, exactly one entry | `victim_ip`, a CIDR |
| `attack_details.attack_uuid`, required | `event_id`, reported as `external_event_id` |
| `attack_details` pps counters | `vector`, by the rule below |
| `attack_details.total_incoming_pps` and `total_incoming_traffic_bits` | `pps` and `bps` |
| `action`: `ban` or `unban` | the event action; confidence from the source's `confidence_mapping` |
| the payload as sent, unmodeled fields included | `raw_details` |
| the credential's bound source | `source`: `fastnetmon-hostgroup` |

**Vector rule.** A ban must carry `incoming_udp_pps`, `incoming_tcp_pps`,
`incoming_syn_tcp_pps` and `incoming_icmp_pps` as nonnegative integers, with
SYN no greater than TCP, since SYN packets are TCP packets. Anything else is
refused with `400` rather than read as zero. If FastNetMon ever reports SYN
above TCP, for example because it averages the two counters separately, that
ban is refused rather than classified; check the controller log for
`exceeds incoming_tcp_pps`. The [host vector rule](#vector-detection) then
applies. FastNetMon's published example
(UDP 5,948, TCP 5,075 of which SYN 1,525, ICMP 1) is `udp_flood`. When that
protocol [does not carry most of the traffic](#when-the-vector-is-unknown), the
vector is `unknown`, for which no prefix police rule exists: a GRE flood on a
hostgroup gets no rule rather than a UDP rule that misses it.

**Unban.** A total-hostgroup unban carries `attack_uuid` but no network.
prefixd finds this source's ban with the same `attack_uuid` and withdraws the
rules that ban created or last extended, through the shared withdrawal
lifecycle: each withdrawal keeps its original rule, actor, reason and
operation ID across retries. A failed or ambiguous delete answers `503`
(`withdrawal_incomplete` or `withdrawal_unknown`) and stays pending; resend the
unban. A later ban for the same network under a new
`attack_uuid` extends the rule, and then only that later attack's unban
withdraws it. An unban whose `attack_uuid` matches no ban from this source,
including a host ban, answers `202` with `no_active_mitigation`, like any unban
with nothing to withdraw. Having no destination, it is not stored, and its
`event_id` is the nil UUID. An unban that arrives while its ban is still in
admission waits for that ban and then withdraws what it installed.

### Set up total-hostgroup ingestion

Enable prefix events for the hostgroup source only, and set the widest prefix
you accept:

```yaml
guardrails:
  allow_detector_prefix: true
  detector_prefix_sources: [fastnetmon-hostgroup]
  dst_prefix_minlen: 24
```

Add a portless UDP prefix police playbook:

```yaml
playbooks:
  - name: hostgroup_udp
    match:
      vector: udp_flood
      scope: prefix
    steps:
      - action: police
        rate_bps: 500000000
        ttl_seconds: 600
```

Mint a token bound to `fastnetmon-hostgroup`, separate from the host token, so
revoking prefix authority never touches host mitigation
([ADR 034](../../adr/034-source-bound-api-tokens.md)). A host token bound to
`fastnetmon` gets `403` for a hostgroup alert:

```bash
(set -C; umask 077; prefixdctl tokens create --name fnm-hostgroup-pop1 --scope ingest --source fastnetmon-hostgroup --pop iad1 > fnm-hostgroup-pop1.token)
```

`set -C` keeps an existing file, which may hold a working token. If the command
fails, remove the file only if it is empty, then retry.

Install `fnm-hostgroup-pop1.token` as `/etc/prefixd/hostgroup.token` on the
FastNetMon host, readable only by the script user.

FastNetMon Advanced runs `notify_script_hostgroup_path` with the alert JSON on
stdin. Its web callback cannot carry a credential, so use a script that adds
the token and posts the JSON unchanged. **Fixture-qualified:** this sketch has
not been qualified against a running FastNetMon Advanced; its JSON mapping and
script were tested only with FastNetMon's published total-hostgroup examples.
In particular, those two published examples carry different `attack_uuid`
values, and its documentation does not say whether an unban repeats its ban's
`attack_uuid`. prefixd assumes it does. If it does not, every hostgroup unban
answers `no_active_mitigation` and nothing is withdrawn early: each rule runs
until its TTL expires and the controller withdraws it.

```bash
#!/bin/sh
# notify_script_hostgroup_path: FastNetMon Advanced writes the alert JSON to stdin.
payload=$(cat)
printf 'header = "Authorization: Bearer %s"\n' "$(cat /etc/prefixd/hostgroup.token)" |
  curl -sS --max-time 10 -K - -X POST "https://prefixd.example.com/v1/signals/fastnetmon" \
    -H "Content-Type: application/json" --data-binary "$payload"
```

This sketch sends once. In a retrying sender, keep the same `attack_uuid`
and action on transport failures, `408 request_body_timeout`, `429 rate_limited`
(wait `retry_after_seconds`), gateway `502`/`504` and transient `503` responses.
Other `4xx` responses and `internal_error` are final. Never resend a refused
prefix as a host event.

### Prefix events from a shim

A shim can instead post to `/v1/events`, for example one event per network of
a multi-network hostgroup, each with a distinct event ID. The same
`fastnetmon-hostgroup` token, allowlist and playbook apply. The shim reads its
token from a file and hands the header to curl on stdin so it never appears in
`ps`:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat /etc/prefixd/hostgroup.token)" |
  curl -K - -X POST "${PREFIXD_API}/v1/events" \
    -H "Content-Type: application/json" \
    -d '{
      "event_id": "fnm-hostgroup-customer-a-1731574800",
      "timestamp": "2026-11-14T09:00:00Z",
      "source": "fastnetmon-hostgroup",
      "victim_ip": "203.0.113.0/24",
      "vector": "udp_flood",
      "pps": 4200000,
      "confidence": 0.9
    }'
```

The `confidence: 0.9` lets one event meet the shipped `min_sources: 1` and
`confidence_threshold: 0.5`; without it, missing confidence counts as 0.0 and
the event is recorded as `awaiting_corroboration` with a reason. An IPv4-mapped
prefix is refused with `400`. To unban, post an event with `"action": "unban"`
and the same `source` and `victim_ip`; prefixd withdraws the live mitigations
that source created for that prefix.

### Prefix police scope

No router platform is qualified for prefix rules. Portless UDP police is an
owner-approved exception, not an operator-confirmed requirement. It is one
shared rate bucket for all UDP to the whole prefix, legitimate DNS and QUIC
included. Size `rate_bps` for the prefix's normal aggregate UDP traffic, not a
per-host figure, and measure how the router allocates the policer (per
interface, line card or system) during qualification before relying on it.

## Overview

FastNetMon detects DDoS attacks via NetFlow/sFlow analysis and calls a notify script when attacks are detected. The `prefixd-fastnetmon.sh` script posts each ban and unban to prefixd as an event, with an ingest token bound to the `fastnetmon` source.

```
FastNetMon → notify script → prefixd → BGP speaker → routers
```

### Choose the mitigation owner

Use the notify script below when prefixd should own mitigation. prefixd applies
inventory ownership, safelists, quotas and TTL limits, evaluates playbooks, and
records mitigation and withdrawal audit history. It supports FlowSpec through
rustbgpd or GoBGP, and opt-in host blackholes through rustbgpd. The dashboard
shows desired intent and the available speaker evidence; neither local RPC
acceptance nor peer health proves router enforcement. To check a live rule on the
router and in customer traffic, see [Is my rule working?](../is-my-rule-working.md).

FastNetMon also has a native rustbgpd action for direct RTBH:

```text
FastNetMon → rustbgpd injection API → routers
```

FastNetMon's source has the action since
[`v1.2.10`](https://github.com/pavel-odintsov/fastnetmon/releases/tag/v1.2.10),
but builds leave it out by default. As checked on 2026-12-25, the official
`v1.2.10` container image is built without it: its sample configuration lists
the `rustbgpd` settings, but `rustbgpd = on` does nothing and logs no error.
The action requires a source build with `-DENABLE_RUSTBGPD_SUPPORT=ON`, plus
`rustbgpd = on` at runtime. It announces
IPv4 `/32` and IPv6 `/128` blackholes, optionally IPv4 customer subnets, and
offers experimental injection leases with `rustbgpd_lease = on`. See
[FastNetMon's native-action guide](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.10/docs/rustbgpd_integration.md)
for its build, transport, router-policy and lease requirements.

The native action sends FastNetMon's bans directly to rustbgpd. Those bans do
not pass through prefixd's admission checks or create prefixd mitigation and
audit records. Choose this path when FastNetMon should own RTBH; use the notify
path when prefixd should apply its policy and own the route lifecycle.

Detector playbooks can select police (rate-limit), discard or a guarded host
blackhole. DSCP marking, redirect-to-IP/VRF and optional source-prefix matching
are manual/VPN-scrubber operations, not playbook actions.

### Keep one writer per speaker target

prefixd requires exclusive administration of its physical speaker target.
Do not enable FastNetMon's native action against that same target, even with
disjoint prefixes. Use separate speaker targets if both systems must inject
routes independently. See
[persistent target ownership](../../reference/speaker-backends.md#persistent-target-ownership).

The following conflict behavior was checked against prefixd source and
rustbgpd `v0.80.1`; it does not qualify a shared-target deployment:

- Normal add/delete calls refuse a leased route held by another owner,
  including calls with no owner. A leased add also cannot adopt an unowned
  route. When such a route already occupies a prefix, prefixd's leased
  blackhole admission returns `409`, retires the new database row locally and
  sends no delete.
  Keep FastNetMon's lease owner distinct from prefixd's; sharing an owner
  removes this protection.
- Before unleased admission, prefixd reads local routes and returns `409`
  without saving or adding if the prefix already has an untracked route.
  This pre-read cannot fence another writer: a later unleased add can replace
  an unowned route, and an unleased delete can remove it. A prefixd admission
  race or reconciliation repair that returns `replaced` increments
  `prefixd_blackhole_replaced_total{pop}` and triggers `PrefixdBlackholeReplaced`.
  That counter records replacements performed by prefixd, not every external
  overwrite; see the
  [replacement-conflict alert](../grafana.md#replacement-conflict-alert).
- When blackhole reconciliation runs, a successful inventory read reports
  routes outside prefixd's ledger in
  `prefixd_unknown_local_routes{kind="blackhole"}`. Unknown and foreign-owner
  routes are left alone. The documented exception is cleanup of a route that
  exactly matches a terminal prefixd-owned snapshot; unleased routes carry no
  writer identity. See
  [blackhole reconciliation](../../reference/speaker-backends.md#blackhole-lifecycle-and-reconciliation)
  for the exact ownership and orphan-cleanup rules.

## Prerequisites

- FastNetMon Community or Advanced installed and configured
- prefixd running with API accessible
- `bash`, `curl` and `jq` on the FastNetMon host. If `PREFIXD_API` points
  at prefixd's native HTTPS listener, curl needs TLS 1.3, which OpenSSL 1.1.1
  and later provide; the listener refuses TLS 1.2. curl linked against
  OpenSSL 3.5 or later also offers the X25519MLKEM768 post-quantum key exchange
  and gets it. Older TLS 1.3 builds use P-384, after one extra round trip if
  they send an X25519 key share first. A client that can do neither ML-KEM nor
  P-384 cannot connect. `curl -V` shows the TLS library. A proxy in front of prefixd applies its own TLS policy
- Network connectivity from FastNetMon to prefixd API

## Installation

1. Copy the notify script to the FastNetMon host. Install `bash`, `curl` and
   `jq` first; the script refuses to send if curl or jq is missing:

```bash
sudo cp scripts/prefixd-fastnetmon.sh /usr/local/bin/
sudo chmod +x /usr/local/bin/prefixd-fastnetmon.sh
```

2. Create an ingest token bound to `fastnetmon` on the controller. The secret
   is printed once, on stdout, so write it straight to a file:

```bash
(set -C; umask 077; prefixdctl tokens create --name fnm-pop1 --scope ingest --source fastnetmon --pop iad1 > fnm-pop1.token)
```

   `set -C` keeps an existing file, which may hold a working token. If the
   command fails, remove the file only if it is empty, then retry.

   Copy the file to the FastNetMon host, install it where only the FastNetMon
   user can read it, and delete the copies:

```bash
sudo install -d -m 0755 /etc/prefixd
sudo install -m 0400 -o fastnetmon fnm-pop1.token /etc/prefixd/fastnetmon.token &&
  rm fnm-pop1.token
```

   An ingest token cannot read data or withdraw anything; it can post events
   only as `fastnetmon`. See [API tokens](../../reference/cli.md#api-tokens)
   for rotation and revocation.

3. Prepare the runtime directory and log. Some packages' units, such as
   Fedora's, run as `fastnetmon`, which cannot create a directory directly in
   `/run`; others run as root. Check
   `systemctl show fastnetmon -p User -p Group` and substitute the actual
   account and group below. The tmpfiles rule takes effect now and at each boot
   without restarting FastNetMon.

```bash
echo 'd /run/prefixd-fastnetmon 0700 fastnetmon fastnetmon -' |
  sudo tee /etc/tmpfiles.d/prefixd-fastnetmon.conf
sudo systemd-tmpfiles --create /etc/tmpfiles.d/prefixd-fastnetmon.conf
sudo touch /var/log/prefixd-fastnetmon.log
sudo chown fastnetmon:fastnetmon /var/log/prefixd-fastnetmon.log
sudo chmod 0600 /var/log/prefixd-fastnetmon.log
```

4. Configure the script in `/etc/default/prefixd`:

```bash
# prefixd API endpoint, required: the HTTPS ingress in front of the controller
PREFIXD_API="https://prefixd-host:8443"

# The ingest token file (preferred), or PREFIXD_TOKEN with the token itself
PREFIXD_TOKEN_FILE="/etc/prefixd/fastnetmon.token"

# Only for a controller with http.auth.mode none: run without a token
# PREFIXD_AUTH_MODE="none"

# Log file location (optional)
PREFIXD_LOG="/var/log/prefixd-fastnetmon.log"

# Elapsed seconds per ban or unban, concurrent ban limit and initial delay
EVENT_RETRY_SECONDS="600"
EVENT_MAX_BANS="64"
EVENT_POST_DELAY_SECONDS="1"

# Upper bound in seconds for a rate_limited retry_after_seconds (optional)
EVENT_RETRY_AFTER_MAX_SECONDS="15"

# Per-attempt bounds in seconds, at least 1 (optional)
EVENT_CONNECT_TIMEOUT_SECONDS="5"
EVENT_MAX_TIME_SECONDS="15"
```

`PREFIXD_API` has no default: the script logs an error and posts nothing
until it is set. Point it at the HTTPS ingress in front of the controller. On
the Compose stack, which does not publish the controller's port 8080, that is
nginx; use its plain `http://<compose-host>` on port 80 only across a trusted
management segment, because the token travels in the clear. On that stack,
`scripts/compose-bootstrap.sh` has already minted an ingest token bound to
`fastnetmon` into `.prefixd/fastnetmon.token`; install that file as the token
file above. That token has no POP binding, so every controller sharing the
database accepts it; mint one with `--pop` for a multi-POP deployment.

The script sources `/etc/default/prefixd` when it exists; variables set there
override the process environment. `PREFIXD_TOKEN_FILE` wins over
`PREFIXD_TOKEN`; if you keep the token in `/etc/default/prefixd` instead, make
that file mode 0600. The script hands the `Authorization` header to curl in a
config on stdin (`curl -K -`), so the token never appears in `ps` or
`/proc/*/cmdline`, and it refuses a malformed token without logging it.

FastNetMon runs the script once per ban and once per unban and never repeats
it. The script branches on the response's stable `code`, never on the human
`error` text. It retries the same event, with the same `event_id`, when prefixd
cannot be reached (a curl transport error), or answers a code it knows is safe
to resend: `request_body_timeout` (`408`), `rate_limited` (`429`), and the
`503` codes `storage_unavailable`, `unavailable`, `lookup_unavailable`,
`standby`, `fence_lost`, `shutting_down`, `ban_admission_changed`,
`automation_changed`, `automation_state_unavailable`, `withdrawal_incomplete`
and `withdrawal_unknown`. A gateway `502` or `504`, or a `503` without a
code, also retries, even with an HTML body. A present but malformed, unknown
or status-inconsistent `503` code is final. So are `401`, `403`, `422`,
`internal_error` (`500`) and conflict codes.
`request_body_timeout` means the request body took longer than 30 seconds to
arrive, so prefixd accepted nothing. A `503` includes a ban that failed on the
database, a standby or draining controller, and a mitigation that changed
during admission.
A `rate_limited` response waits `retry_after_seconds` when that field is a
whole nonnegative number, clamped to `EVENT_RETRY_AFTER_MAX_SECONDS` (default
15) so a server value cannot hold the notify call open for minutes. A
missing or invalid `retry_after_seconds` uses the normal backoff. A rate
limit always waits at least one second, even with a zero hint or cap.

The script reads the full attack dump to determine the vector, rates and
source port shares. It sends the request body through a file descriptor,
not on curl's command line. `raw_details.raw` keeps the first 65,536
characters and appends `[truncated by prefixd-fastnetmon]` for longer
dumps. This keeps the request below the controller and nginx limits of
1 MiB even after JSON escaping. A local failure to execute curl (exit
126 or 127) is final. Check the executable and service environment.

### Delivery during a restart

Community starts a separate thread for each notification. The script allows
`EVENT_RETRY_SECONDS` (600 seconds by default) for registration, queueing
and HTTP attempts. Reading and preparing the attack dump does not count
against that budget. An unban gets the same window because a
lost unban can drop clean traffic until the rule expires. Allow time for the
last wait and request: with the defaults, budget **nine minutes** for the
outage, not the full ten. There is no replay after the deadline. Monitor
`prefixd-fastnetmon` at `user.err` for `retry budget exhausted` and check
the detector's ban list against active rules.

The delay starts at `EVENT_POST_DELAY_SECONDS` (1), doubles to 15 seconds,
and adds zero to two seconds of jitter after the first wait. Each request
gets at most `EVENT_MAX_TIME_SECONDS` (15) or the remaining budget. A
positive legacy `EVENT_POST_ATTEMPTS` still cuts retries short. Remove it
to use the whole window. Use whole seconds, with positive timeouts and
budget. A zero initial delay allows one immediate retry.

Use a single service user and consistent `PREFIXD_API` spelling per target.
The script separates controllers by a hash of the URL. It stores transient
tickets and locks, not credentials or request bodies, in the [private runtime
directory](#installation). An exported `XDG_RUNTIME_DIR` overrides `/run`;
it must belong to the service user and have mode 0700. The script reclaims
dead tickets for the address during registration and scans other addresses
when the retry pool fills. It never replays a dead sender's report.

If the script cannot establish order before the first send, it logs
`sending one unordered ban` and tries a ban once, but refuses an unban.
This includes missing `flock` or `sha256sum`, unsafe storage and a wait that
uses up the retry budget. The last attempt can take up to one request timeout
beyond the budget. An unordered unban could withdraw a newer rule. Check the
log and `user.err` and compare the ban list with active rules. Missing
`logger` affects only syslog reporting.

Each endpoint has a long retry pool for `EVENT_MAX_BANS` bans (64 by default)
and 16 unbans. Calls estimate pool use from the current tickets. Overflow
calls log `long retry pool full` and get at most three HTTP attempts. They
still wait in order for the full remaining budget: a request timeout limits
one HTTP attempt, not the wait for an earlier report.
Raising the limit costs processes and detector threads. The shipped nginx
does not rate-limit `/v1/events`; the shipped controller allows a burst of
500 events, but rule quotas still apply and `422` is final.

For one address, registration before reading the attack dump determines
order. Incoming and undirected unbans cancel all older waiting bans.
An outgoing unban cancels only waiting outgoing bans. This is narrower
than withdrawal of already stored rules without a direction. A ban never
cancels an unban: even a ban in the same direction might create no rule.
Each call waits for all earlier calls that still need to send, including
their retries. The wait and any send lock contention count against the
retry budget. Other addresses need not wait through those retries.
A request already sent cannot be recalled: even after curl
times out the controller can still commit it. Check active rules if requests
overlap or time out. Stopping FastNetMon through systemd also stops waiting
scripts; they do not resume when the service starts. Keep the detector
running through a controller restart. The [Wanguard recipe](wanguard.md)
does not retry.

A retried ban counts as recorded intent only when curl completes with `409`,
the JSON code is `duplicate_event`, `event_outcome.outcome` is `mitigated`, `extended`,
`covered` or `dry_run`, and every listed mitigation ID is a complete UUID. The list must not
be empty. It logs `INTENT_RECORDED`, which does not prove current enforcement;
refused, interrupted, differently coded or incomplete responses remain errors.
A `duplicate_event` whose outcome is `paused` with an empty mitigation ID list
is final: it logs `PAUSED` and exits successfully, because a pause recorded the
ban and a resend stays a duplicate. A `duplicate_event` on the first attempt or
on an unban is a final error, as is any other recorded outcome. The script refuses to
run at all without a token, unless `PREFIXD_AUTH_MODE=none`. A `403`
(`forbidden`, `source_not_bound` or `token_pop_mismatch`) means the token is not
bound to `fastnetmon`, or is bound to another POP. Other `409` codes are
conflicts with speaker or injection ownership, not duplicates, and end retries.
A retryable `503` can be returned after the event row was stored. New
incomplete attempts resume with the same event ID on their original POP;
another POP returns `conflict_wrong_pop` without a recorded outcome. Use
separate event IDs for separate intended POP admissions. Committed intent
returns `duplicate_event` with its recorded outcome. Historical ambiguous
attempts are refused with `conflict_ban_admission_unknown`; inspect them before
authorizing a new event ID. Check `GET /v1/mitigations`, not just the event. Point `PREFIXD_API` at the active
controller, or at a load balancer that routes by `GET /v1/ready`; see
[controller fence and rolling deploys](../upgrading.md#controller-fence-and-rolling-deploys).

5. Configure FastNetMon to use the script. Edit `/etc/fastnetmon.conf`:

```ini
notify_script_path = /usr/local/bin/prefixd-fastnetmon.sh
```

`notify_script_path` is the only notify-script setting in FastNetMon Community. The script file must exist when FastNetMon starts, or notifications are disabled.

Setting `notify_script_path` replaces any existing notify script. To keep an existing script running beside prefixd, install a wrapper that buffers stdin once and runs both scripts in parallel so a slow or failing first script cannot delay or stop `prefixd-fastnetmon.sh`, make it executable, and point `notify_script_path` at `/usr/local/bin/fastnetmon-notify-wrapper.sh`:

```bash
#!/bin/bash
set -u
umask 077
payload=$(mktemp) || exit 1
trap 'rm -f "$payload"' EXIT
# FastNetMon sends details only with a ban. On an unban, do not wait for them.
if [[ "${4:-}" == ban && ! -t 0 ]]; then cat > "$payload"; fi

/usr/local/bin/existing-notify.sh "$@" < "$payload" &
existing_pid=$!
/usr/local/bin/prefixd-fastnetmon.sh "$@" < "$payload" &
prefixd_pid=$!

wait "$prefixd_pid"
prefixd_rc=$?
wait "$existing_pid" || true
exit "$prefixd_rc"
```

6. Restart FastNetMon:

```bash
sudo systemctl restart fastnetmon
```

## Community heartbeats

The notify script runs only on a ban or unban. To notice a stopped collector
on a quiet day, run the separate [heartbeat sender](../../../scripts/prefixd-fastnetmon-heartbeat.py)
on the Community host. It needs Linux, systemd and Python 3.9 or later.
For containers, use the [starter kit companion](../../tutorials/fastnetmon-starter.md#monitor-the-collector).

### Choose what to watch

On a controller with `http.auth.mode: credentials`, add
`heartbeat_interval_seconds: 90` under the existing `sources.fastnetmon`
entry in `correlation.yaml`. Run `prefixdctl reload` as Admin. The interval
is the maximum gap, not the send period. The timer runs about every 30 seconds
with up to three seconds of jitter. A missed run is not replayed.

Leave `FASTNETMON_COUNTER=off` for a quiet link. For a feed that normally
advances within the gap, also set `heartbeat_traffic: true` on that source
and select **one** input on the sender:

| `FASTNETMON_COUNTER` | Community metric |
| --- | --- |
| `netflow` | [`fastnetmon_netflow_ipfix_all_protocols_total_flows`](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.10/src/netflow_plugin/netflow_collector.cpp#L156-L157) |
| `sflow` | [`fastnetmon_sflow_flow_samples`](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.10/src/sflow_plugin/sflow_collector.cpp#L117) |

These are aggregate counters. One exporter can mask another's failure.
A heartbeat does not prove the ban hook works or a router installed a rule.

In `/etc/fastnetmon.conf`, enable [local metrics](https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.10/src/fastnetmon_logic.cpp#L3294-L3332)
even for a liveness-only watch. Replace existing settings rather than adding
duplicates. Apply them at a planned restart; restarting can lose the ban list.

```ini
prometheus = on
prometheus_host = 127.0.0.1
prometheus_port = 9209
```

### Install the timer

Mint a separate credential on the controller. Substitute the actual POP.
This grant also permits attack reports as `fastnetmon`; it is not limited to
heartbeats. Run only one sender for this POP and source.

```bash
(set -C; umask 077; prefixdctl tokens create --name fnm-heartbeat --scope ingest --source fastnetmon --pop iad1 > heartbeat.token)
```

Transfer the file securely to the collector. From the matching prefixd source
checkout there, install the file and units. Replace the URL with the controller's
HTTPS origin. If you set `heartbeat_traffic: true`, replace `off` with the
counter you chose above; otherwise traffic turns stale on a healthy feed. The system trust store must verify the certificate. Plain HTTP
is for literal loopback addresses and the isolated starter kit only.

```bash
sudo install -d -o root -g root -m 0700 /etc/prefixd-heartbeat
sudo install -o root -g root -m 0400 heartbeat.token /etc/prefixd-heartbeat/token
sudo install -m 0755 scripts/prefixd-fastnetmon-heartbeat.py /usr/local/bin/
sudo install -m 0644 scripts/prefixd-fastnetmon-heartbeat.{service,timer} /etc/systemd/system/
sudo tee /etc/prefixd-heartbeat/env >/dev/null <<'EOF'
PREFIXD_API=https://prefixd.example.com
FASTNETMON_COUNTER=off
EOF
sudo systemctl daemon-reload
sudo systemctl start prefixd-fastnetmon-heartbeat.service
sudo systemctl enable --now prefixd-fastnetmon-heartbeat.timer
```

Remove the transfer copies after installation. Keep these files out of
`/etc/prefixd`: the timer runs as root, and on a host that also runs prefixd the
controller's account can write there. The sender reads one token line
from a root-owned regular file with no group or other access. To choose a
different path, set `PREFIXD_TOKEN_FILE` in `/etc/prefixd-heartbeat/env`. Never put the
token itself in that file or on a command line.

### Check results

Run `prefixdctl status` with an operator token. Check for `fastnetmon: current`
and a heartbeat age that resets on each send. For failures, read
`journalctl -u prefixd-fastnetmon-heartbeat.service` and the
[HTTP status table](../../reference/api.md#detector-heartbeat).

- The sender reads `fastnetmon.service`'s main PID, checks the process name
  and start time, fetches `http://127.0.0.1:9209/metrics`, and checks the
  identity again. It requires HTTP 200 and a numeric
  `fastnetmon_total_simple_packets_processed`. A stopped or replaced process,
  timeout, invalid response or body over 256 KiB means **no POST**.
- On a traffic watch, the first sample, a lower value, a new process, a
  reboot or an input change starts a baseline with **unknown** age. A missing
  or invalid selected counter also sends null and drops the baseline.
  Only an increase starts the clock. An unchanged value reports whole seconds
  since the last observed increase, including suspend time. Private state in
  `/run/prefixd-fastnetmon-heartbeat` advances even when delivery fails.
  Null does not erase previously received evidence on the controller.
- Each run makes at most one POST with a two-second deadline. A name lookup
  that hangs can take longer; systemd ends the whole run after 10 seconds. Only
  `204` succeeds. No redirects, response body processing or immediate retries,
  even on `429` or `503`. The next run takes a fresh sample.

In a test environment, stop the feed alone: heartbeats stay current while
traffic turns stale. Stop Community: after the gap the watch turns silent.
Restart and send flows to see progress again. An enforced controller opens an
[operational incident](../alerting.md#when-a-detector-goes-silent) within five
seconds of the gap in normal operation. Both detector faults share the detector
incident of the location. It clears after 60 seconds of health, or two reconciliation
intervals if that is longer. Set
`operations: true` on each alert destination that should receive it. These states do
not change rules. See [detector heartbeats](../../reference/configuration.md#detector-heartbeats).

To retire the watch, remove both heartbeat settings and reload. Disable the
timer with `sudo systemctl disable --now prefixd-fastnetmon-heartbeat.timer`,
stop the service, revoke `fnm-heartbeat` with `prefixdctl tokens revoke
fnm-heartbeat`, and remove `/etc/prefixd-heartbeat`, the units,
the script and the runtime directory. Run `sudo systemctl daemon-reload`. Leave the
notify hook and its token in place.

## How It Works

### Ban Flow

1. FastNetMon detects attack on victim IP
2. Calls script with args: `$1=IP $2=direction $3=chosen-side pps $4=ban` and writes the attack details to its stdin
3. Script generates a unique UUID `event_id` for each ban occurrence. The
   victim always comes from `$1`: a manual IPv6 ban's stdin says
   `IP: 0.0.0.0`. It sends `direction` from `$2` and maps the anchored
   `Total incoming/outgoing pps` and `Total incoming/outgoing traffic` lines
   to `pps`/`bps` and `outgoing_pps`/`outgoing_bps`; `$3` is the chosen
   side's pps and is never sent as incoming `pps` on an outgoing ban.
   FastNetMon truncates Mbit/s, so incoming bits use the upper bound
   (`N * 1000000 + 999999`) and outgoing bits the lower bound
   (`N * 1000000`). When both incoming pps and incoming traffic are zero, the
   script sends `bps: 0` instead of `999999`.
4. Sends `POST /v1/events` with `action: "ban"`, `pps` and `bps` as the
   incoming pair, `outgoing_pps` and `outgoing_bps` as the outgoing pair, and
   numeric `confidence: 0.9`, keeping the same `event_id` throughout the
   [retry window](#delivery-during-a-restart)
5. prefixd stores the event, applies ownership, correlation and playbook gates,
   then admits a mitigation and attempts the announcement; any gate can stop the
   ban without a mitigation

The script assigns `0.9` to a ban, matching the native JSON adapter's default
ban confidence. This lets a single ban meet the shipped correlation settings
(`min_sources: 1`, `confidence_threshold: 0.5`). Inventory ownership, playbooks
and guardrails still apply; a stricter correlation policy may require more
signals. The `sources.fastnetmon.confidence_mapping` setting applies to
`POST /v1/signals/fastnetmon`, not this script's `POST /v1/events` payload.

Older copies of the script omit confidence. With correlation enabled, missing
or null confidence counts as zero: the event is recorded as
`awaiting_corroboration` with a null `mitigation_id` and a `reason` naming the
missing confidence, and no mitigation is created. The script logs that status as
`NO_MITIGATION` and does not retry. Copy the updated script to the FastNetMon
host when upgrading; updating only the prefixd container does not replace it.

The script distinguishes a recorded event from an admitted mitigation: a 2xx
response without `mitigation_id` logs `NO_MITIGATION (<code>, status=...)`
instead of `SUCCESS (<code>, status=...)`. Read the response body:

| HTTP | Body | Meaning | Next check |
|------|------|---------|------------|
| 202 | `accepted` with `mitigation_id` | mitigation created | `announcement_outcome` and speaker export state |
| 202 | `extended` with `mitigation_id` | existing mitigation extended | — |
| 202 | `covered` with `mitigation_id` | a live [blackhole at transit providers](../../reference/api.md#blackhole-at-transit-providers) covers the host already; nothing changed, and prefixd does not confirm the drop | its end: an unban does not stop it |
| 202 | `warning` and `mitigation_id` | Some rules were not confirmed as created or extended. FastNetMon maps no destination ports, so destination splits and policy omissions do not occur here | The script logs `SUCCESS` and does not retry; check active rules before creating missing ones by hand or sending a new event ID |
| 202 | `awaiting_corroboration` without `mitigation_id` | Group below the effective source count or confidence threshold; `reason` names the failed comparisons | Check `correlation.yaml`, confidence sent by the detector and the group window |
| 202 | `accepted_no_mitigation` | victim not in the effective inventory | `/etc/prefixd/inventory.yaml` in the controller |
| 202 | `outgoing_only` without `mitigation_id` | Explicit outgoing report with incoming below one tenth of outgoing in both packets and bits. The event is stored with both rate pairs and `reason`; no rule, group or speaker call was made, and an `event.outgoing_only` alert is sent | [outgoing reports](#outgoing-reports); check the host and its egress. A resend returns `202` and sends no second alert |
| 202 | `attack_already_ended` without `mitigation_id` | A matching detector end was already stored; no rule was created or extended. A success | check the audit entry naming the ban and, for a matching ID, the unban. Use a fresh event ID for each attack; a resend returns the same answer |
| 202 | `paused` | automatic mitigations are paused at this POP; the attack ID stays used up after resume | [paused automation](../troubleshooting.md#automatic-mitigations-are-paused) |
| 202 | `accepted_no_playbook` | policy produced no rule: no playbook matched, or its initial step has no action | effective `playbooks.yaml` |
| 400 | `validation_failed`, `malformed_json` | invalid event | error text; final |
| 403 | `forbidden`, `source_not_bound`, `token_pop_mismatch` | the token is not bound to `fastnetmon`, or is bound to another POP | `prefixdctl tokens list` |
| 408 | `request_body_timeout` | the request body took longer than 30 seconds to arrive; nothing was accepted | the script retries the same event ID; check the network path |
| 422 | `invalid_body` or a guardrail code such as `safelisted`, `quota_exceeded` | guardrail or VPN scope refused; the event may still be recorded. `details.renewed` names a smaller rule that was renewed instead | the code and error text: safelist, quota, `l3vpn` capability |
| 429 | `rate_limited`, `retry_after_seconds` | event rate limit | `http.rate_limit`; the script retries after the bounded wait |
| 409 | `duplicate_event` with `event_outcome`; or a `conflict_*` code | completed duplicate; historical unknown outcome, speaker binding, owner or POP conflict | only a retried ban's `duplicate_event` is interpreted; other conflicts are final |
| 500 | `internal_error` | an unexpected server error, such as a stored row that cannot be decoded | the script does not retry; read the controller log |
| 503 | `storage_unavailable`, `unavailable`, `lookup_unavailable`, `standby`, `fence_lost`, `shutting_down`, `ban_admission_changed`, `automation_changed`, `automation_state_unavailable`, `withdrawal_incomplete`, `withdrawal_unknown` | the database failed or was too slow, controller unavailable, withdrawal incomplete, or a mitigation changed during admission | the script retries the same event ID; inspect the final response if retries exhaust |

`SUCCESS` means prefixd committed mitigation intent (created or extended) and
returned its ID; it does not prove the speaker exported the rule or a router
installed it. Check `announcement_outcome` and the speaker export state.
`NO_MITIGATION` is a warning: the script exits 0. Do not retry
`awaiting_corroboration`. Read `reason`; older scripts that omit confidence
produce `confidence not sent, counts as 0.0;`. A repeat with the same source
and event ID gets `409` if prefixd saved the outcome, except a stored
`outgoing_only` report, which answers `202` again with the same status and
sends no second alert. An `attack_already_ended` resend also answers `202`
with the same status and creates no rule. If the outcome write failed, the
ban can be evaluated again. Down peers do not prevent prefixd from recording intent; check the
announcement and export separately.

The shipped safelist covers `10.0.0.0/8` and `192.168.0.0/16`; an owned victim
inside either range is refused with 422. Use a real owned prefix for lab tests;
a TEST-NET address is unowned unless you add it to the effective inventory.

Compose keeps `inventory.yaml`, `playbooks.yaml` and `correlation.yaml` in the
`prefixd-config` volume. Editing the copies under `configs/` in the checkout
does not change the running controller; read `/etc/prefixd/` inside the
controller (or use the dashboard editors). See the
[quickstart configuration notes](../../tutorials/quickstart.md#configuration-and-persistence).

### Outgoing reports

FastNetMon Community detects either direction when
`process_outgoing_traffic = on`, which FastNetMon's sample config sets.
It picks the reported direction from the larger total pps, or when the two
pps values differ by less than 1000, from the larger bytes per second; a tie
is outgoing. `$2` is that direction and `$3` is the chosen side's pps, so on an
outgoing ban `$3` is outbound and is never sent as incoming `pps`.

The native endpoint applies the same test to `attack_detection_threshold_direction`,
`total_incoming_pps`, `total_incoming_traffic_bits`, `total_outgoing_pps` and
`total_outgoing_traffic_bits` on host and total-hostgroup alerts. When a report
passes it, the endpoint reads the kind of attack from the outgoing counters: a
host that sends a SYN flood and gets a few ACKs back is stored as `syn_flood`.
Every other report keeps the kind of its incoming counters.

An explicit outgoing ban creates no rule only when both:
`incoming_pps < outgoing_pps / 10` and `incoming_bps < outgoing_bps / 10`.
Prefixd protects as today when either incoming rate is at or above one
tenth of its outgoing counterpart, when any of the four rates is missing,
when one incoming rate is zero and the other is not, or when `$2` is
incoming or absent. A victim that answers a SYN flood one for one keeps its
rule, and a blackhole playbook follows the same decision. The script sends
the anchored `Total` lines from the header before the packet dump; missing
lines are omitted, which protects. Incoming Mbit/s uses its upper bound and
outgoing Mbit/s its lower bound because FastNetMon truncates the value. When
both incoming pps and incoming traffic are zero, the script sends `bps: 0`
instead of the upper bound so the controller sees both incoming rates at zero.
Otherwise an incoming `0 mbps` with nonzero pps is sent as `999999 bps`, an
upper bound below 1 Mbit/s, not a measurement; stored reasons and alerts show
that bound.

A skipped report is stored with outcome `outgoing_only` and a `reason` naming
both rate pairs, and answers `202` with no `mitigation_id`. No mitigation,
group, speaker call or incoming corroboration occurs. A resend returns the
same `202`, creates nothing and sends no second alert. Preview, dry-run and
observe mode make the same decision.

Each new skipped report sends one `event.outgoing_only` alert naming the
source, address and both rate pairs. The alert text states why it matters:
FastNetMon Community calls the notify script once per ban and once per unban,
and suppresses another ban while the host stays in its ban list or packet
bucket. With the upstream sample's `ban_time = 1900` (about 32 minutes) and
`unban_only_if_attack_finished = on`, IPv4 unbans wait further while the
attack continues. IPv6 unbans ignore `unban_only_if_attack_finished` and
unban after `ban_time`. An `outgoing_only` skip leaves the host on
FastNetMon's ban list, so prefixd may hear nothing about that host for the
whole window; an incoming attack during it is not reported.

When the alert arrives, check the host's outbound traffic and the sender
path: it may be spoofing a source, running a reflection service, or sending
an attack from a compromised host. Confirm whether the host is also
receiving an incoming attack before using an operator mitigation or manual
rule; do not resend the report as incoming merely to force a rule. PagerDuty
and Opsgenie key the incident by the event ID and leave it open for a person
to close; a destination with an explicit `events` list receives this alert
only after `event.outgoing_only` is added to its list. See
[alerting](../alerting.md).

**Upgrade order.** Upgrade the controllers before the notify script and
before enabling `process_outgoing_traffic`. An old script against a new
controller sends no typed `direction`, so it behaves as before and protects
every ban. A new script against an old controller sends `direction` and the
outgoing rates, which the old controller ignores; it would treat an outgoing
report as an incoming ban and may install a rule for a host that is only
sending. Keep `process_outgoing_traffic = off` until every controller that
can receive the script's events is upgraded.

### Unban Flow

1. FastNetMon attack subsides
2. Calls script with args: `$1=IP $2=direction $3=chosen-side pps $4=unban`; no attack details are sent
3. Script sends `POST /v1/events` with `action: "unban"`, `direction` from
   `$2`, `source: "fastnetmon"` and the victim from `$1`, retrying a
   connection error or a retryable error code like a ban. An outgoing unban
   omits `$3` from incoming `pps`.
4. prefixd withdraws every live mitigation for that victim on its POP that
   `fastnetmon` created, comparing the address in canonical form, and answers
   `withdrawn` with their IDs. With none left it answers
   `no_active_mitigation`, which the script logs as `NO_MITIGATION` and treats
   as done. While any source has
   [`reports_end`](../../reference/configuration.md#open-attacks) on, a rule that
   an open attack of another source still lists stays, and an unban that withdrew
   nothing else answers `rule_kept`; the script logs that as `NO_MITIGATION
   (202, status=rule_kept)` and is done too. If a delete fails or its outcome is unknown, prefixd answers
   `503` with the withdrawal intent recorded; the script resends the same
   event, and prefixd reuses the pending intent. If a gateway loses a
   successful withdrawal response, resending the same ID returns `202
   withdrawn` with the original targets. An outgoing unban leaves a
   live rule alone only when that rule's latest same-source event is
   explicitly `incoming`; if another source extended the rule, the triggering
   event decides. Rows from before the upgrade or without a direction
   withdraw as usual, and an unban that selects an exact episode by event UUID
   bypasses this check. So does an unban with the ban's own `event_id` while
   `reports_end` is on for the source; the bundled script never reuses an ID. See
   [outgoing reports](../../reference/api.md#outgoing-reports). An incoming
   or absent unban direction withdraws as before.

Other sources' mitigations for the same victim and manual mitigations are
never touched. The controller pairs by victim, not by the script's tickets:
a re-ban that extended a mitigation,
an unban after a lost earlier unban, and a ban sent before an upgrade all pair
by victim. The withdrawal is audited as the token, `token:<name>`, with the
reason `Detector unban: fastnetmon`.

### Long attacks

FastNetMon reports an attack once and stays silent until its unban, so without
renewal a rule ends at its TTL while the attack may go on. With
[`reports_end: true`](../../reference/configuration.md#open-attacks) for
`fastnetmon`, prefixd shows the attack as open until the unban, renews a
qualifying live FlowSpec rule at half TTL up to its automatic stop, warns with
`attack.ending` when at most 15 minutes remain to that stop and at least half
of the interval from the rule's start has passed, and sends
`attack.unprotected` when the attack has no live rule, when some rules were
refused and at least one is live, or when the answer is `unknown` whether or
not a rule is live. FastNetMon does not need to repeat a ban to keep a rule
alive. New installs have the setting; existing installs add it to the source in
`correlation.yaml`:

```yaml
sources:
  fastnetmon:
    weight: 1.0
    type: detector
    confidence_mapping: {}
    reports_end: true
```

`reports_end` is per source, works with correlation off, and applies to both the
script's `POST /v1/events` and the native endpoint's ban. `prefixd --check` prints
the effective setting and maximum ages. A qualifying live detector FlowSpec rule
is renewed at half TTL until its automatic stop at the attack's maximum age for
that action or the rule lifetime cap; a rule that stops qualifying ends at its
deadline. An attack without an end closes at the longer of the two
`timers.open_attack_max_age_seconds` values: six hours from receipt by default
for both police and discard.

`attack.ending` is the warning that automatic protection is about to stop. It is
due when at most 15 minutes remain to the automatic stop and at least half of
the interval from the rule's start to that stop has passed; the start is
`created_at` unless renewal is blocked, when it is `updated_at`. With the
default ages it comes at 5:45 hours for a police rule and at 45 minutes for a
discard rule. It names the address, vector, action, exact stop in UTC and, when
extension is the remedy, the rule's mitigation ID. A police rule and its attack
both end at 6 hours by default, so at the age limit the warning says no further
alert will come and to extend the live enforced FlowSpec rule by ID for longer
protection; the attack age does not cap an operator extension. A discard rule
ends at 1 hour while the attack stays open to 6 hours, so the warning says the
attack stays open without this rule and `attack.unprotected` follows at 1 hour.
A rule at `guardrails.max_lifetime_seconds` cannot be extended (the request is
refused with `422`); after it stops, a person can create a new rule. A detector
that still sees the attack after it closes must report it under a fresh event
ID, or a person can create a new rule after the rule stops.

The script can deliver a report up to ten minutes late. prefixd counts the age
from the time it receives the ban, and an unban ends every attack that is stored
by then. If a ban is first stored after its own unban, prefixd cannot tell: the
attack stays open until the next unban for that victim or its maximum age. The
script cancels a waiting ban when the unban arrives, so this needs a request that
was already on its way.

A FastNetMon restart loses its bans without sending unbans. Such an attack stays
open until the next unban for the same victim or its maximum age; the rule is not
extended. `fastnetmon-hostgroup` cannot have the setting yet: an unban without a
known ban is not stored, and its configuration is refused.

### Idempotency

Each ban uses a unique `event_id`, which prevents permanent duplicate collisions after a ban→withdraw→re-ban cycle and allows ongoing attacks to extend TTL through scope matching.

### Cover the Community ban window

FastNetMon Community reports a ban once. With `reports_end: true`, the shipped
`udp_flood` rule renews from that one report at half TTL, so FastNetMon never
needs to repeat the ban. A TTL of 600 seconds is recommended. An unban
still withdraws the rule at once.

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

Without `reports_end`, or for a source that cannot keep an attack open, the rule
ends at its TTL. For `ban_time` 1900, budget another 200 seconds for the periodic
unban check and delivery: set `ttl_seconds: 2100` on each FlowSpec step
Community can select, including fallbacks. That margin is not a guarantee, and
2100 seconds also works with `reports_end`. If the unban is lost, legitimate
traffic can be limited or dropped for the remaining TTL or, with renewal, until
the automatic stop at the attack's maximum age.

For a 2100-second TTL, raise `timers.max_ttl_seconds` from 1800 to at least 2100
in `prefixd.yaml`. If set, `guardrails.max_lifetime_seconds` limits the total
time from creation and must also allow 2100. Restart with the new settings
before saving longer steps. Run `prefixd --check --config /etc/prefixd` on the
complete files.

Longer rules occupy quota longer. Size `quotas.max_active_per_customer`
(default 20) for simultaneous victims times the rules per ban, plus other
active rules. With `guardrails.max_ports: 5`, eight eligible destination
ports can take two rules, so 20 such victims need 40 slots. Amplification
rules can split source ports separately and add a fragment rule. Check
`max_active_per_pop` (200), `max_active_global` (500) and the router's
filter capacity before raising limits. `max_new_per_minute` (30) counts
new rules at the POP, not reports: 40 new rules in one minute need at
least 40, plus room for other admissions, including blackholes.

### Blackholes (RTBH)

FastNetMon Community users usually mitigate with remotely triggered blackhole
(RTBH) host routes. prefixd turns a ban into a blackhole when the matching
playbook's step is `action: blackhole` and the event's `source` is listed in
`blackhole.detector_sources`
([ADR 027](../../adr/027-blackhole-mitigations.md)). A blackhole drops all
traffic to the victim, so it is opt-in at every layer. In `prefixd.yaml`:

```yaml
timers:
  max_ttl_seconds: 2100          # FlowSpec police step below
blackhole:
  enabled: true
  next_hop_ipv4: 192.0.2.66        # the routers' discard next hop
  next_hop_ipv6: "2001:db8::66"
  max_ttl_seconds: 3600
  detector_sources: [fastnetmon]   # the script posts source "fastnetmon"
```

Blackholes need the rustbgpd backend and a nonempty safelist; see the
[blackhole configuration](../../reference/configuration.md#blackhole). In
`playbooks.yaml`, one playbook per vector the script sends (`udp_flood`,
`udp_amplification`, `syn_flood`, `ack_flood`, `icmp_flood` and `unknown`).
`udp_amplification` without its own playbook falls back to the `udp_flood`
playbook. The first playbook that matches wins, so either replace the vector's
FlowSpec playbook or put a narrower blackhole playbook above it. This one
blackholes FastNetMon bans of at least 10 Gbit/s and polices the rest:

```yaml
playbooks:
  - name: fastnetmon_rtbh_udp
    match:
      vector: udp_flood
      source: fastnetmon
      min_bps: 10000000000
    steps:
      - action: blackhole
        ttl_seconds: 1900   # separate blackhole cap; drops all traffic
  - name: udp_flood_police
    match:
      vector: udp_flood
    steps:
      - action: police
        rate_bps: 5000000
        ttl_seconds: 2100
```

Without `min_bps`, every FastNetMon UDP ban becomes a blackhole. A ban that
carries no traffic counters, such as a manual `fastnetmon_api_client` ban, never
reaches a floor. See [match criteria](../../reference/configuration.md#match-criteria).

A blackhole step takes no `rate_bps` and matches only the victim's `/32` or
`/128`. The allowlist is authorization: only a token bound to `fastnetmon`
(or an Admin) can post as that source, and a ban from any other source gets
`422` instead of a blackhole. A repeated ban extends the blackhole, capped at
`blackhole.max_ttl_seconds` from now. The script's unban withdraws blackholes
like any other mitigation that `fastnetmon` created for the victim.

**Rehearse in dry-run first.** Set `mode: dry-run` in `prefixd.yaml` and restart the
controller; reloading playbooks or `correlation.yaml` does not change the mode. Confirm:

```bash
prefixdctl status | grep '^Mode:'
```

It must say `Mode: dry-run`. Stop if it says `enforced` or `unavailable`, and follow the
[dry-run rollout](../../cookbook/dry-run-rollout.md), including its warning that an
existing enforced deployment with active rules must clear them first. In `mode:
dry-run`, the same configuration creates and audits the blackhole, shows it in the
dashboard and API, and sends nothing to the speaker.

**Enforced mode and the injection lease.** The rustbgpd injection lease lets
the speaker remove a dead controller's routes on its own. With rustbgpd, set
`blackhole.leased: true`: enforced detector blackholes are then
added under the controller's lease, and if prefixd stops, rustbgpd removes
them within `blackhole.lease_seconds` (60 by default). See
[leased blackholes](../../reference/configuration.md#leased-blackholes).
Without the lease, startup and playbook reload or save refuse a blackhole step
in enforced mode unless `detector_sources` is nonempty; a nonempty list is the
opt-in to unleased detector blackholes. Startup then logs a warning, health
detail reports `speaker.detector_unleased: true` and
`prefixd_blackhole_detector_unleased` is `1`.

**The remaining gap without the lease.** TTL expiry needs the running
controller. If prefixd stays down while rustbgpd keeps running, unleased
detector blackholes stay announced
until prefixd returns or an operator withdraws them on the speaker, and the
victim stays unreachable. When prefixd returns, reconciliation expires overdue
blackholes at once and removes routes left behind by blackholes that already
ended, with the audit reason `orphaned after controller downtime`. Routes
prefixd cannot match exactly to its own records are reported, never deleted.
Monitor the controller independently of BGP health with the
[down alerts](../grafana.md#alert-rules).

**Router and speaker requirements.** On eBGP, rustbgpd replaces prefixd's
next hop with its own, so the router's import policy must match BLACKHOLE
(`65535:666`) and set a discard next hop itself. Over an IPv4 session, set
`local_ipv6_nexthop` on the rustbgpd neighbor, or IPv6 blackholes are silently
withheld; the [FRR blackhole receipt](../../reference/qualification/blackhole-frr-2026-10-19.md)
shows both. prefixd refuses `0.0.0.0` and `::` as next hops, which speakers
commonly read as next-hop-self: RTBH needs the discard next hop that the edge
routers map to null.

**RPKI filters.** A blackhole `/32` or `/128` is usually longer than its
covering ROA's maxLength, so it is RPKI-Invalid where it is validated. A policy
that drops Invalid routes before it accepts BLACKHOLE then drops every
blackhole. This applies to receiving routers and, from rustbgpd 0.87.0, to the
speaker's own export policy. Permit BLACKHOLE (`65535:666`) before any such
filter on every validating hop, or exempt the RTBH sessions, then test one ban
end to end. [RPKI filters](../../reference/speaker-backends.md#router-and-speaker-requirements)
has the details and an example for rustbgpd.

#### Blackhole TTL

FastNetMon Community calls the script once on ban and once on unban, with no
refresh in between, and skips detection for a host it already considers
banned. If prefixd expired a blackhole before FastNetMon's `ban_time`, the
host would stay unprotected until that ban ended. Keep:

```text
ban_time  <=  playbook blackhole step ttl_seconds  <=  blackhole.max_ttl_seconds
```

FastNetMon's shipped `ban_time` is 1900 seconds, and
`blackhole.max_ttl_seconds` defaults to 3600. With FastNetMon's default
`unban_only_if_attack_finished = on`, an IPv4 unban can come later than
`ban_time` while the attack continues, without calling the script again.
prefixd still expires the blackhole at its TTL in that case, so attack traffic
can reach the victim until FastNetMon unbans and bans it again. That gap is
accepted rather than allowing uncapped blackholes. Blackholes are never renewed
or extended. If the attack is still open, `attack.ending` warns when at most 15
minutes remain to the blackhole's expiry and at least half of the interval from
its start (`updated_at` for a blackhole, since renewal is blocked) has passed.
When FastNetMon still holds the ban, that warning says the attack stays open
without this rule after the automatic stop and gives the attack's closing time.
After the blackhole stops, reassess and create a new rule if protection is
still needed; a detector that still sees the attack after its maximum age must
report it again under a fresh event ID.

## Vector Detection

For incoming attacks, the native JSON endpoint and the notify script compare
packets per second. On outgoing reports the script keeps the protocol and
token classification; incoming replies do not change it.
A `syn_flood` needs **more than 60%** of TCP packets to be SYN, and the SYN
rate must exceed both UDP and ICMP. Otherwise the leading protocol wins:
UDP, ICMP or TCP (`ack_flood`). Exactly 60% is not enough. The native
endpoint breaks ties in that order and reports `unknown` for all-zero rates.
The [traffic share checks](#when-the-vector-is-unknown) apply afterward.

On ban, the script reads FastNetMon's `Attack protocol:` line for the leading
protocol toward the victim:

| `Attack protocol:` | prefixd Vector |
|--------------------|----------------|
| `udp`              | `udp_flood` (or `udp_amplification`, below) |
| `icmp`             | `icmp_flood`   |
| `tcp`              | `syn_flood` or `ack_flood` by the packet counters above |

Background SYN counters or TCP ACK samples in the dump therefore cannot turn a
UDP flood into a TCP rule. If the TCP or SYN packet counter is missing, the
script falls back to `syn` and `ack` tokens for TCP, or `unknown` if neither
appears. If the protocol line is missing or says `unknown`, the script infers
the protocol from these tokens and still checks the counters for TCP:

| Detail token                       | prefixd Vector |
|------------------------------------|----------------|
| `syn` / `syn_` / `tcp_syn`         | `syn_flood`    |
| `ack` / `ack_` / `tcp_ack`         | `ack_flood`    |
| `icmp` / `icmp_`                   | `icmp_flood`   |
| `udp` / `udp_`                     | `udp_flood`    |
| Other / no signal                  | `unknown`      |

Rules that keep the mapping honest:

- Lines reporting a **zero metric** (`outgoing udp traffic: 0 mbps` or `incoming tcp syn pps: 0 packets per second`) are ignored — FastNetMon lists every protocol it tracks, and idle counters must not select a vector.
- TCP flag tokens are matched before `udp` for mixed floods.
- Protocol tokens are bounded by non-alphanumeric characters, including
  underscores: `tcp_ack` matches ACK, while `Attack_type` does not match `ack`.
  A value such as `Attack_type: udp_flood` still contains a separate `udp`
  token and selects `udp_flood`.

### When the vector is unknown

FastNetMon counts GRE, ESP and every other protocol only in its total, so
`Attack protocol:` can name TCP for a few hundred packets beside a GRE flood.
For an incoming attack, the script and the
[native JSON endpoint](#native-json-endpoint) therefore compare the leading
protocol with the total. The vector becomes `unknown` when:

| Leading protocol | `unknown` when |
| --- | --- |
| any | it has less than half of the incoming packets |
| UDP | more than half of the incoming bits are outside TCP, UDP and ICMP, for example small game packets beside a GRE flood |
| TCP, with SYN packets below half of all incoming packets | its share of the packets plus its share of the bits is less than 100%, for example small ACKs beside a flood of large UDP packets |

ICMP, and TCP whose SYN packets alone are half of all incoming packets, need
only the first row: that is no normal share for either. A download or QUIC at
the same time therefore does not hide a SYN, ICMP or small-packet UDP flood that
has at least half of the packets. Large ESP or GRE packets do hide a
small-packet UDP flood, for example on a VPN endpoint: that is `unknown`.

Another case stays unclear: a small ACK flood beside a large UDP download has the
same counters as the ACKs of normal traffic beside a UDP flood. Both are
`unknown`.

The rule is the same whichever threshold started the attack, because Community
does not report the threshold, and flow counts have no protocol. A missing or
zero total is not compared, and an outgoing attack keeps its vector. On the native
endpoint, an attack that the host itself [sent](#outgoing-reports) is compared
with the outgoing total.

With the shipped playbooks, `unknown` selects `unknown_conservative`: one rule
that polices **all** traffic to the victim to 1 Mbit/s. Its TTL is 60 seconds,
but with `reports_end: true`, which new installs have, prefixd renews it for as
long as the attack stays open, up to its automatic stop (6 hours by default; see
[long attacks](#long-attacks)). It covers the flood whatever its protocol, and
the victim's legitimate traffic shares the same 1 Mbit/s for all that time. Set
its rate for that effect, or remove the playbook to install nothing for such an
attack. `unknown` is also a correlation group of its own: with `min_sources: 2`
it does not corroborate another detector's `udp_flood`.

### Destination ports

The bundled script does not report destination ports. UDP and TCP police
playbooks therefore match the victim and protocol without a destination-port
component. The service's `allowed_ports` cannot stand in for attack evidence:
a UDP flood to port 80 must not produce a rule only on the service's DNS and
NTP ports.

The [2026-11-16 qualification receipt](../../reference/qualification/fastnetmon-community-2026-11-16.md)
records that earlier mismatch. Its route-lifecycle result does not establish
attack coverage; the updated lane checks coverage separately.

Protocol-only policing also limits legitimate traffic of that protocol to the
victim. The listed service ports are not protected exceptions. Size the rate
for that effect, or set `require_top_ports: true` to decline portless events
and supply destination ports from a detector that observes them. A detector
that reports destination ports follows the [destination-port selection and
splitting rules](../../reference/api.md#destination-ports-and-splitting); a new
event ID with the same report omits the same ports again, so only a manual rule
or a shorter report covers omitted ports. A UDP/TCP detector discard without
destination ports is refused. A FastNetMon alert carries none, so a playbook for
larger attacks can't use `discard`. If such a rule is refused while a smaller
police rule is live, prefixd
[renews the smaller rule](../../reference/configuration.md#keep-a-working-rule-after-a-refusal)
and names it in the `422` body. A host unban still withdraws it. Explicit reflector source-port rules below retain
their own matching behavior.

### UDP amplification

When the vector is `udp_flood`, the script also reads the sampled packets
FastNetMon writes under `Attack traffic dump`, one line per packet:

```text
2026-10-19 14:02:00.000000 198.51.100.10:123 > 203.0.113.10:40000 protocol: udp frag: 0  packets: 1 size: 486 bytes ttl: 54 sample ratio: 1024
```

The sample holds both directions. For an incoming attack the script counts only
packets whose destination is the victim, so the answers of a flooded DNS or NTP
server do not turn a direct flood into amplification from port 53 or 123.

It sums those UDP packets per source port, weighted by `packets`, and keeps
each port whose share of sampled UDP packets is at least
`PREFIXD_SRC_PORT_MIN_SHARE` (default `0.2`), ranked by share, at most 64.
If any port qualifies, the event is sent as `udp_amplification` with those
ports in `top_src_ports`; prefixd then keeps only ports in its
[reflector-port library](../../reference/configuration.md#amplification).
Otherwise the event stays `udp_flood`, as it does for a dump with no UDP
lines, lines that do not parse, or an invalid `PREFIXD_SRC_PORT_MIN_SHARE`.
TCP and ICMP attacks are never sent as amplification. IPv6 dumps work the
same way; the port follows the last colon of the source address.

The dump holds at most `ban_details_records_count` packets (20 in FastNetMon's
shipped `fastnetmon.conf`, 50 in its code default), so shares are coarse
samples, not a ranked attack summary. Without a `udp_amplification` playbook,
or when no port is in the library, prefixd handles the event as `udp_flood`.
The default library includes 53: a source-port rule containing it also drops
the victim's replies from external DNS resolvers while it is live.

```bash
# Optional: the share of sampled UDP packets a source port needs (above 0, at most 1)
PREFIXD_SRC_PORT_MIN_SHARE="0.2"
```

### Native JSON endpoint

`POST /v1/signals/fastnetmon` takes FastNetMon's JSON callback directly. When
the attack is UDP-dominant and the payload carries `packet_dump_detailed`,
prefixd applies the same rule, comparing each entry's `destination_ip` with
`ip`, with `amplification.min_src_port_share`, and keeps only library ports. A
total-hostgroup alert (`alert_scope: "hostgroup"`) becomes a prefix event
instead; see
[carpet bombing and prefix events](#carpet-bombing-and-prefix-events). See the
[API reference](../../reference/api.md#fastnetmon-webhook).

## Testing

Before you connect FastNetMon,
[test a sample attack against your playbooks](../../reference/configuration.md#test-playbooks-before-you-save-them)
in the dashboard or with `prefixdctl events preview`.

Test the script manually:

```bash
# Simulate ban for an address the effective inventory owns.
echo "Attack details: UDP flood" | /usr/local/bin/prefixd-fastnetmon.sh 203.0.113.10 incoming 1000000 ban

# The outcome, with the mitigation ID, is in the script log.
tail -n 2 /var/log/prefixd-fastnetmon.log

# Simulate unban
/usr/local/bin/prefixd-fastnetmon.sh 203.0.113.10 incoming 0 unban </dev/null
```

### Interop lane

`just interop-fastnetmon` runs FastNetMon Community with this script
against prefixd, rustbgpd and FRR, and CI runs it on every change to the
script. The dated records under [tested versions](#tested-versions) list what it
covers. Two of their findings matter for an install:

- The official `fastnetmon-community` container image has neither `curl` nor
  `jq`; add both, as the lane's image does.
- A manual `fastnetmon_api_client ban` sends all-zero counters, so the script
  sends vector `unknown`. It creates a mitigation only if a playbook matches
  `unknown`, as the shipped `unknown_conservative` does.

The current lane requires a wrong-source ingest token and an operator token to
receive `403`, and a legacy shared bearer to receive `401`. All three must leave
no event, mitigation or FRR rule behind. Each run records the installed
FastNetMon, `curl` and `jq` package versions.

**Fixture-qualified:** FastNetMon Advanced is not qualified against a live
system; the native host JSON mapping is tested with locally built payloads
following FastNetMon's published field names, and the total-hostgroup mapping
with the published JSON examples. The
[2026-11-16 receipt](../../reference/qualification/fastnetmon-community-2026-11-16.md#fastnetmon-advanced-unqualified)
lists the open items and the manual procedure.

## Troubleshooting

### Check logs

```bash
tail -f /var/log/prefixd-fastnetmon.log
```

### Common issues

1. **Connection refused**: Verify `PREFIXD_API` is reachable
1. **TLS handshake fails** (curl exit 35, `alert protocol version`): curl's
   TLS library lacks TLS 1.3, or offers neither ML-KEM nor P-384 key exchange,
   which prefixd's native listener requires. Use a curl built against OpenSSL
   1.1.1 or later with its default groups
1. **503 Service Unavailable**: Read the response `code`. A standby or draining
   controller (`standby`, `fence_lost`, `shutting_down`), unavailable storage
   (`storage_unavailable`, `lookup_unavailable`, `unavailable`), a changed
   mitigation (`ban_admission_changed`, `automation_changed`,
   `automation_state_unavailable`) or a pending withdrawal
   (`withdrawal_incomplete`, `withdrawal_unknown`) can return `503`. The script
   retries the same event ID for these codes and for a `503` without a code.
   Use `GET /v1/ready`
   to route delivery to a ready controller on the original POP; recovery of
   storage or pending withdrawal may still be needed there.
2. **401 Unauthorized**: the token is not a valid API token, or it was
   revoked or expired; the error names which. A value from the removed
   `PREFIXD_API_TOKEN` is refused as malformed
3. **403 Forbidden**: the token is not an ingest token bound to `fastnetmon`
   (the error names the bound source), or it is bound to another POP. An
   operator token cannot post events
3. **422 Unprocessable**: A guardrail refused the mitigation, for example a
   safelisted victim, a quota, an unsupported VPN scope, or a blackhole
   playbook whose `source` is not in `blackhole.detector_sources`. An unowned
   victim is not a 422: it returns `202 accepted_no_mitigation`.
4. **No mitigation created**: Read the `NO_MITIGATION` or `SUCCESS` line in the
   script log and map its `status` with the table under [Ban Flow](#ban-flow).
   `awaiting_corroboration` means the group is below its thresholds and its
   `reason` names which comparison failed; update older scripts that omit
   confidence. `accepted_no_mitigation` means the victim is unowned,
   `accepted_no_playbook` means no playbook matched, and
   `attack_already_ended` means a matching detector end was already stored;
   use a fresh event ID for each attack.
5. **Unban says `NO_MITIGATION`**: nothing that `fastnetmon` created for the
   victim is live on this POP; it may have expired, been withdrawn, or been
   created by another source.

### Debug mode

Inspect `/var/log/prefixd-fastnetmon.log` and the response mapping under
[Ban Flow](#ban-flow). Keep shell tracing (`set -x` or `bash -x`) disabled:
it prints token assignments and the Authorization header passed to curl.
If tracing was enabled, restrict access to the captured output and revoke the
exposed token before installing a replacement.

## Advanced: Custom Vector Mapping

Edit the script's vector detection section to change the mapping. The vector
must be one prefixd accepts (`udp_flood`, `udp_amplification`, `syn_flood`,
`ack_flood`, `icmp_flood` or `unknown`) and needs a matching playbook. Use
`udp_amplification` with `top_src_ports` for reflection attacks rather than a
per-protocol name; the script already does this from the packet dump.

## Security Considerations

1. **Token security**: Keep the ingest token in a 0400 file owned by the
   FastNetMon user and point `PREFIXD_TOKEN_FILE` at it. The token can post
   events only as `fastnetmon`; revoke it with `prefixdctl tokens revoke` if
   the host is compromised.

2. **Network security**: Use TLS for production deployments (configure `PREFIXD_API=https://...`)

3. **Log rotation**: Configure logrotate for `/var/log/prefixd-fastnetmon.log`
