# Troubleshooting Guide

Compose examples use the primary `rustbgpd` profile and controller service
`prefixd-rustbgpd`. For the GoBGP profile, use `gobgp` and
`prefixd-gobgp`; do not enable both. Follow the [quickstart](../tutorials/quickstart.md)
to start a fresh stack. Bare `docker compose up -d` does not start a controller.
Profile selection does not change the database's
[speaker ownership binding](upgrading.md#speaker-ownership-upgrade).

The dashboard and API share `http://localhost` through nginx; the controller's
port 8080 is not published. Protected curl examples below assume an operator
API token in `PREFIXD_TOKEN` and, for event ingestion, an ingest token in
`PREFIXD_INGEST_TOKEN`, both created with `prefixdctl tokens create`; see
[API tokens](../reference/cli.md#api-tokens). curl reads the header from stdin
(`-K -`), so the token stays off the command line. A logged-in browser session
works for the dashboard.

## Quick Diagnostics

```bash
# Check health
curl http://localhost/v1/health | jq

# Check status
prefixdctl status
prefixdctl peers

# Check logs
docker compose logs -f prefixd-rustbgpd
journalctl -u prefixd -f

# Check metrics from the trusted container/management network
curl -s http://prefixd:8080/metrics | grep prefixd_
```

Default Compose does not publish the API listener, and nginx and the dashboard
proxy block metrics. From the host, use Prometheus at `127.0.0.1:9091` or Grafana
at `127.0.0.1:3001` instead.

---

## Event Ingestion Issues

### Events Not Creating Mitigations

**Symptoms:** Events return 202 but no mitigations appear.

**Check the response:**
```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_INGEST_TOKEN" |
curl -K - --fail-with-body --silent --show-error -X POST http://localhost/v1/events \
  -H "Content-Type: application/json" \
  -d "{\"timestamp\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",\"source\":\"test\",\"victim_ip\":\"203.0.113.10\",\"vector\":\"udp_flood\",\"bps\":5000000000,\"confidence\":0.95}"
```

**Common causes:**

| Response | Cause | Fix |
|----------|-------|-----|
| 401 Unauthorized | Missing, unknown, malformed, revoked or expired token | Check `PREFIXD_INGEST_TOKEN` and `prefixdctl tokens list` |
| 403 Forbidden | A role that cannot ingest, or a token bound to another POP | Check the token's scope and POP |
| 422 Unprocessable | Guardrail rejection, including safelist, quota or unsupported VPN scope | Check the error message; `prefixdctl safelist list` |
| 202 `accepted_no_mitigation` | IP not in the effective inventory | Read `/etc/prefixd/inventory.yaml` in the controller |
| 202 `accepted` | prefixd created a mitigation, but that does not prove router enforcement | Check `mitigation_id`, `announcement_outcome` and the router |
| 202 `awaiting_corroboration` | No rule created or extended | Read `reason` and check the detector score, distinct sources and playbook overrides. Do not retry this event. |
| 202 `paused` | Automatic mitigations are paused at this POP | See [automatic mitigations are paused](#automatic-mitigations-are-paused) |
| 202 `accepted_no_playbook` | No enabled playbook matches the vector | Check `/etc/prefixd/playbooks.yaml` |
| 429 Too Many Requests | Rate limited | Wait or increase limits |

**Debug inventory lookup:**
```bash
# Check the effective inventory inside the controller. Compose stores it in
# the prefixd-config volume; editing configs/inventory.yaml does not change it.
docker compose exec -T prefixd-rustbgpd cat /etc/prefixd/inventory.yaml | grep 203.0.113

# Check safelist
prefixdctl safelist list
```

### Automatic Mitigations Are Paused

**Symptoms:** bans answer `202` or `200` with `paused`, the dashboard shows
"Automation is paused" above every page, or the `PrefixdAutomationPaused` alert
fires.

An Admin paused automatic mitigations at this POP. Detector bans are recorded and
create or extend nothing. Unbans, expiry, reconciliation and manual actions
continue. A pause holds across restarts and failovers and never ends by itself.

In the dashboard, an Admin uses **Settings → System → Resume automation**. It
shows who paused and why, the numbers of the review, and asks for a reason. Fix
the detector first, as in step 2. The same steps with the API:

1. Find out who paused and why:

   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
   curl -K - --fail-with-body --silent --show-error \
     http://localhost/v1/automation | jq
   ```

2. Fix or isolate the detector first, for example by revoking its ingest token.
   Also revoke a faulty corroborating source: signals from the pause that have
   not expired still count after resume.
3. Read the review:

   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
   curl -K - --fail-with-body --silent --show-error \
     http://localhost/v1/automation/review | jq
   ```

   `paused_events` lists what was held back. Their event IDs stay used up. **An
   attack that is still running under one of them does not come back after
   resume**, also not an Alertmanager alert that keeps its `fingerprint` and
   `startsAt`. `unprotected_attacks` lists the rules of open attacks that ended
   during the pause, with the match and action to copy. It needs
   [`reports_end`](../reference/configuration.md#open-attacks) for the source.
   Create a manual mitigation for each real attack, or have the
   detector start a new episode with a new event ID.
   `expiring_soon` lists rules that end soon and that detectors did not extend.
4. Resume:

   ```bash
   printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
   curl -K - --fail-with-body --silent --show-error -X POST \
     http://localhost/v1/automation/resume \
     -H "Content-Type: application/json" \
     -d '{"reason": "detector fixed"}' | jq
   ```

| What you see | Cause | What to do |
|--------------|-------|------------|
| `state: unknown`, and bans answer `503` | The database could not be read. prefixd refuses the ban instead of guessing | Restore PostgreSQL. Detectors resend on `503` |
| Pause or resume answers `503` with "not confirmed" | The database or the commit reply failed; the change may or may not be saved | Read `GET /v1/automation`, then repeat the request |
| Pause or resume answers `503` with "standby" | This controller does not hold the POP's fence | Send it to the active controller |
| `local_drain: unknown` | The pause is saved, but a ban from before it was still running after 10 seconds | Check the active mitigations for one rule too many and withdraw it |
| A resend answers `409` with outcome `paused` after resume | The ID was used up during the pause | Create a manual mitigation or send a new event ID |

See the [API reference](../reference/api.md#automation-pause).

### Guardrail Rejections

**Symptoms:** Events rejected with 422 status.

**Common rejections:**

| Error | Cause | Fix |
|-------|-------|-----|
| `destination prefix /N violates length constraint (min=/X, max=/Y)` | Manual CIDR outside guardrail bounds | Use a host /32 or /128, or widen `guardrails.dst_prefix_minlen`/`dst_prefix_maxlen` |
| `TTL too short/long` | Outside bounds | Check `timers.min_ttl_seconds` and `timers.max_ttl_seconds` |
| `quota exceeded` | Too many mitigations | Increase quota or wait for expiry |
| `new mitigation rate exceeded` | `quotas.max_new_per_minute` mitigations already created at this POP in the last 60 seconds | Wait for the window to pass or raise the limit |
| `too many ports` | A manual request exceeded `guardrails.max_ports` (default 5). An oversized static source-port list fails playbook load, reload or edit. | Shorten the list. Detector [destination ports split across rules](../reference/api.md#destination-ports-and-splitting). |

### Unbans Answer 503 on PostgreSQL 16

**Symptoms:** With prefixd 0.31.0 or 0.31.1 on PostgreSQL 16, detector unbans
answer `503` with `detector unban storage unavailable; nothing was deleted,
resend it`, and resending rarely helps. The controller logs:

```text
detector unban storage access failed, error: database error: error returned from
database: cannot start subtransactions during a parallel operation
```

The rule stays active. The attack counts as open, so with `reports_end: true`
the rule is also renewed until `timers.open_attack_max_age_seconds` or its
lifetime limit.

**Cause:** PostgreSQL plans the unban lookup with parallel workers, and
PostgreSQL 16 then refuses an address function that the lookup calls. PostgreSQL
17 and later accept it. The planner takes workers after a burst of attacks, in
tests from 60,000 attacks received within six hours on a new database, and
somewhere between 95,000 and 125,000 with two million older events. It also does
when the `events` table has no statistics, for example after `pg_upgrade`: then an
ordinary history of 500,000 events was enough.

**Fix:** Upgrade to a release with migration 043. Until then, change the function
once. This locks no table, needs no restart and applies to the next unban. The full
rule list gets somewhat slower until the upgrade:

```bash
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U prefixd \
  -c 'ALTER FUNCTION prefixd_victim_inet(text) PARALLEL UNSAFE'
```

With about 200,000 attacks in six hours, some unbans can still answer `503`, now
with `canceling statement due to statement timeout` in the log. PostgreSQL then
spends most of the time compiling the query. Turn that off for the database and
restart prefixd:

```bash
docker compose exec -T postgres psql -X -v ON_ERROR_STOP=1 -U prefixd \
  -c 'ALTER DATABASE prefixd SET jit = off'
docker compose --profile rustbgpd restart prefixd-rustbgpd
```

With GoBGP, restart `prefixd-gobgp` with `--profile gobgp` instead. After the
upgrade, undo the setting with `ALTER DATABASE prefixd RESET jit` and restart once
more. Migration 043 replaces the function in either case.

Then find the rules whose unban failed. A detector that does not resend its unbans
leaves them active, so [withdraw](../reference/api.md#withdraw-mitigation) those
whose attack is over. If the table had no statistics, also run `ANALYZE`.

---

## BGP Issues

### Session Not Established

**Check rustbgpd:**

```bash
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock health
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock neighbor
```

**GoBGP compatibility profile:**
```bash
# Docker
docker compose exec gobgp gobgp neighbor

# Bare metal
gobgp neighbor
```

**GoBGP output example:**
```
Peer            AS  Up/Down State       |#Received  Accepted
10.0.0.1     65000 01:23:45 Establ      |        0         0
```

**If State is not "Establ":**

| State | Cause | Fix |
|-------|-------|-----|
| Idle | No route to peer | Check network/firewall |
| Active | TCP connection failing | Firewall, wrong IP, or [Docker's extra hop](#ebgp-router-next-to-a-docker-host) |
| OpenSent | Capability mismatch | Check AFI/SAFI config |
| OpenSent, while the router says Active | The router's packets expire at the Docker host | See [Docker's extra hop](#ebgp-router-next-to-a-docker-host) |
| OpenConfirm | Authentication failed | Check MD5 password |

**Debug connectivity:**
```bash
# Test TCP 179
telnet 10.0.0.1 179
nc -zv 10.0.0.1 179

# Check firewall
iptables -L -n | grep 179
```

#### eBGP router next to a Docker host

With the published port, an eBGP session to a router on the host's own subnet
never reaches `Established`. rustbgpd can stay at `OpenSent` while the router says
`Active`. A capture on the host shows the connection open,
then ICMP `time exceeded` sent to the router, because the router sends TTL 1
and the published port is one hop more:

```bash
sudo tcpdump -ni <interface> 'tcp port 179 or icmp[icmptype] == icmp-timxceed'
```

For an IPv6 session, the speaker's log instead shows `inbound connection from
unknown peer` with a Docker bridge address such as `172.18.0.1`.

| Router | Fix |
|--------|-----|
| eBGP on the host's subnet, or any IPv6 session | [Router overlay](../tutorials/quickstart.md#peer-with-a-router); for GoBGP, [its own address](deployment.md#gobgp-next-to-the-router) |
| eBGP several hops away | Published port, with multihop on the router, and [on GoBGP](deployment.md#docker-gobgp-profile) |
| iBGP | Published port |

### FlowSpec Not Reaching Router

**Check rustbgpd's retained local intent:**

```bash
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock \
  --json flowspec received 0.0.0.0 --family ipv4_flowspec
docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock \
  --json flowspec received 0.0.0.0 --family ipv6_flowspec
```

**GoBGP compatibility profile's accepted local RIB:**
```bash
# IPv4 FlowSpec
docker compose exec gobgp gobgp global rib -a ipv4-flowspec

# IPv6 FlowSpec
docker compose exec gobgp gobgp global rib -a ipv6-flowspec
```

Neither local inventory proves export or router enforcement. If a local rule is
absent on the receiving router:

1. Check BGP session includes FlowSpec AFI/SAFI
2. Check router import policy accepts FlowSpec
3. Check FlowSpec validation settings

### Create Returns `announcement_outcome: unconfirmed`

A `202` with `"announcement_outcome": "unconfirmed"` means the mitigation was
saved but the speaker did not confirm the add within the three-second
[interactive deadline](../reference/speaker-backends.md#interactive-speaker-deadline),
or answered with an error. Do not resubmit: the row is active and
reconciliation repairs it from the saved intent. If every create returns this,
the speaker is slow or not answering. Check its health and logs, then confirm the
rule appears in the local inventory above after the next reconciliation pass.

### Withdrawal Returns 202 Pending or 503 Unknown

A withdrawal `202` means the intent was saved but completion is unconfirmed.
The body gives the last known `status` (which can be out of date), the
`operation_id`, `requested_at`, `actor` and `reason`. The mitigation keeps its
status, re-announcement is blocked, and reconciliation retries the same
operation with the original actor and reason. A speaker that does not answer
within three seconds produces this every time. Re-read the mitigation rather
than withdrawing again, and fix the speaker; the request completes on the first
reconciliation pass after the speaker answers. Do not recreate the rule.

A `503` with `"withdrawal": "unknown"` and code `withdrawal_unknown` means the
initial withdrawal COMMIT reply was lost. Check the mitigation's
`withdrawal_pending`, terminal status and audit before retrying. A `503` with
`"withdrawal": "not_saved"` means that attempt saved nothing and sent no
delete. Stored-data decode failures keep `500`; check the controller logs.

A `503` with code `creation_unknown` means the same for a new manual mitigation:
the database did not confirm the save. The mitigation may exist and be active, so
look for the victim in the mitigations and the audit log before you create it again.

---

### Possible late FlowSpec add

A delete can reach the speaker before an earlier add. If the add lands last,
the speaker can keep a rule for a mitigation that prefixd shows as withdrawn
or expired. A `possible late add` warning identifies a matching withdrawal by
`mitigation_id` and `operation_id`. It does **not** prove who installed the
current rule. Treat `prefixd_unknown_local_routes{kind="flowspec"}` as the
alert even if you see no warning.

1. Check the [local inventory](../reference/api.md#local-flowspec-inventory)
   and the speaker views [above](#flowspec-not-reaching-router). For VPN rules,
   use `--family l3vpn_ipv4_flowspec` or `--family l3vpn_ipv6_flowspec` with
   `rbgp flowspec received 0.0.0.0`. Confirm the
   POP, backend, target, owner, family, RD, all match components, action and
   route targets against the saved withdrawal and audit history. Check all
   active and escalated rows, including overdue ones, and pending operations
   for the same match. A new action can reuse the old match. If an operation
   is pending, let prefixd finish it. Stop if another writer, a guarded
   diversion or missing history makes ownership uncertain.
2. Arrange a maintenance window. Block detector and manual admissions, drain
   outstanding writes and quiesce **all** writers, including standby takeover
   and reconciliation. Pausing automation alone isn't enough. Stopping
   controllers also stops TTL processing and can let unrelated leases expire.
   A timeout doesn't cancel a dispatched RPC. If you can't establish that
   earlier writes have drained, don't delete by hand. A delayed delete can
   remove a newly admitted rule. Read the speaker and ledger again before
   acting. If the rule has lapsed, skip the delete.
3. **rustbgpd:** use the operator socket. List the rule without `--json`.
   Paste the text inside `match [...]` into `MATCH` and set `OWNER` to the
   verified injection owner. For a global IPv4 rule:

   ```bash
   docker compose exec rustbgpd rbgp --addr unix:///run/rustbgpd/grpc.sock \
     flowspec delete -a ipv4_flowspec --match "${MATCH:?}" --owner "${OWNER:?}"
   ```

   Use the listed family for IPv6 or VPN and supply `--rd` for VPN. Omit
   `--owner` only for a verified unleased rule. Never override ownership.
   Leave other rules on the shared lease alone.
4. **GoBGP:** the local RIB has no injection owner. Require separate evidence
   from the writer's records. With the GoBGP v4 client, call
   `api.GoBgpService/DeletePath` on the bound speaker with `table_type` set
   to `TABLE_TYPE_GLOBAL`, the listed IPv4 or IPv6 FlowSpec `family`, and
   `path` containing that family, the exact local FlowSpec `nlri` and
   `is_withdraw: true`. Leave `uuid` and `vrf_id` empty. Never send a
   family-wide delete or use a peer's path as the local match.
5. Confirm absence on a fresh complete speaker read. If the reply is
   ambiguous, keep admissions blocked until you resolve it. Restore writers
   and check the next reconciliation, peer exports and router state separately.

## Router-Specific Issues

### Juniper (Junos / Junos Evolved)

For setup and a short check table, see the [Juniper guide](juniper.md). Tested on vJunos-router 25.4R1.12 with prefixd 0.30.0 and rustbgpd 0.88.0 ([receipt](../reference/qualification/junos-end-to-end-2026-12-20.md)); an earlier GoBGP lab report used cJunosEvolved 25.4R1.13-EVO.

#### Check FlowSpec Routes

```junos
# Show FlowSpec table (this is where prefixd rules appear)
show route table inetflow.0

# Detailed view with actions
show route table inetflow.0 extensive

# Show specific prefix
show route table inetflow.0 match-prefix 203.0.113.10
```

#### Check BGP Session

```junos
# Session status
show bgp neighbor 10.10.0.10

# FlowSpec-specific
show bgp neighbor 10.10.0.10 | match "NLRI|flowspec"

# Received routes
show route receive-protocol bgp 10.10.0.10 table inetflow.0
```

#### Common Juniper Issues

**Open Message Error (subcode 7) - session won't establish:**

The address families configured on the router and on the speaker must match. This
error was seen when the Junos neighbor had only `family inet flow` while GoBGP
advertised `inet-unicast` alongside `inet-flow`; with rustbgpd and all four
families configured on the router (as in the
[guarded Junos recipe](../reference/vendors.md#juniper-junos--guarded-recipe)),
this did not happen.

```
show log messages | match bgp
# BGP_NLRI_MISMATCH: mismatch NLRI: peer: <inet-unicast> us: <inet-flow>
# NOTIFICATION sent: code 2 subcode 7 (unsupported capability)
```

**Fix:** Match the configured families on both sides. If you run GoBGP with a
FlowSpec-only Junos neighbor, configure the GoBGP neighbor with **only**
`ipv4-flowspec`:

```toml
# configs/gobgp.conf - neighbor must have ONLY flowspec family
[[neighbors]]
  [neighbors.config]
    neighbor-address = "10.0.0.1"
    peer-as = 65000
  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-flowspec"
  # Do NOT add ipv4-unicast here
```

For the compatibility profile, restart GoBGP after changing the config:
`docker compose --profile gobgp restart gobgp`. `docker compose up -d` does not
notice an edited file. BGP sessions drop. The controller keeps running and
announces its active rules again within one reconciliation interval, 30 seconds
by default, with the same IDs and deadlines.

**The API answers `502` after a GoBGP restart, and the controller logs
`failed to lookup address information`:**

The controller is on a network that no longer exists. Up to 0.31.1, any restart
or crash of GoBGP does this. Recreate both, then move to the layout with
[its own network service](upgrading.md#gobgp-network-service):

```bash
docker compose --profile gobgp up -d --no-build --force-recreate gobgp prefixd-gobgp
```

On the current layout, only a restart of `prefixd-gobgp-net` outside Compose
causes it. The same command recovers, and
`docker compose --profile gobgp restart gobgp-net` avoids it.

**"License key missing; requires 'BGP' license":**

This warning appears on cJunosEvolved. Import, discard and blackhole routes worked
with it, but the container did not enforce rate limits. Do not assume the warning is
harmless.

**FlowSpec validation rejecting routes:**
```junos
# Check validation status
show route table inetflow.0 extensive | match "validation"

# Disable validation only on the dedicated session to prefixd's speaker
set protocols bgp group PREFIXD neighbor 198.51.100.10 family inet flow no-validate PREFIXD-IN
```

**Missing or overly broad import policy:**

Do not use `term accept-all then accept` in production. Use the host-only import policy, `prefix-limit drop-excess` cap, and `interface-group exclude` in the [guarded Junos recipe](../reference/vendors.md#juniper-junos--guarded-recipe).

**Rule appears in `inetflow.0` ("installed") but counters stay at zero:**
```junos
# Inspect per-rule packet/byte counters in the dynamic PFE filter
show firewall filter __flowspec_default_inet__

# Ensure RFC 8955 term order is active
set routing-options flow term-order standard
commit

# Check PFE filter programming on the affected FPC
start shell pfe network fpc0
show filter
```
Common causes: failed unicast validation (`show route table inetflow.0 extensive`), the ingress interface is in an excluded `interface-group`, an earlier firewall filter or legacy term order matched first, or PFE TCAM exhaustion / `NOT CONSISTENT` filter state.

#### cJunosEvolved Lab Issues

**ZTP running / config not applied:**

The startup config must use `FXP0ADDR` (not `FXP0ADDRESS`) for the management IP token.
Check boot log: `docker exec <container> cat /home/evo/boot.log`

**"System is not yet ready" on `docker exec cli`:**

The outer container's `cli` is not the Junos CLI. Connect via serial console instead:
```bash
docker exec <container> bash -c '(echo "admin"; sleep 1; echo "admin@123"; sleep 3; echo "show bgp summary"; sleep 3) | telnet 127.0.0.1 8601'
```

Or SSH once the router is fully booted: `ssh admin@<mgmt-ip>` (password: `admin@123`)

**vJunos-router won't boot in a VM:**

This is a documented Juniper limitation - vJunos cannot run inside a VM (no nested virtualization).
Use cJunosEvolved instead, which works on any host with KVM.

#### Debug FlowSpec Processing

```junos
# Trace BGP updates
set protocols bgp traceoptions file bgp-trace
set protocols bgp traceoptions flag update detail
commit

# View trace
show log bgp-trace | match flowspec

# Clean up
deactivate protocols bgp traceoptions
commit
```

### Arista (EOS)

We have no tested EOS recipe. See the
[import checklist](../reference/vendors.md#arista-eos--import-checklist-no-tested-recipe)
for what the import must do and the known traps.

```eos
! FlowSpec rules received over BGP
show bgp flow-spec ipv4

! Installed rules and counters
show flow-spec ipv4
```

If a rule is received but not installed, check that FlowSpec is enabled on the
interface and that the TCAM profile includes FlowSpec. If the BGP session closed,
check whether the peer went above `maximum-routes`.

### Cisco IOS XR

We have no tested IOS XR recipe. See the
[import checklist](../reference/vendors.md#cisco-ios-xr--import-checklist-no-tested-recipe)
for what the import must do and the known traps.

```cisco
! FlowSpec rules received over BGP
show bgp ipv4 flowspec
show bgp vpnv4 flowspec

! Installed rules and counters
show flowspec summary
show flowspec ipv4 detail
show flowspec vrf <name> ipv4 detail
```

If a rule is received but not installed, check that local installation is enabled for
that address family or VRF, that the line card supports FlowSpec, and that the
interface has no PBR or MAP-E configuration. If no rule is received, check the route
policy and FlowSpec validation. If the BGP session closed, check whether the peer went
above `maximum-prefix`.

---

## Authentication Issues

### Dashboard Login Fails

**Check operators exist:**
```bash
docker compose exec prefixd-rustbgpd prefixdctl operators list
```

**Create operator** (the password prompt hides input):
```bash
docker compose exec prefixd-rustbgpd prefixdctl operators create --username admin --role admin
```

These setup commands use the container's `DATABASE_URL` directly. Native
installations must set that variable for the deployment's database.

**Forgot the password?** An Admin can set it under **Settings → Access**. For
the only Admin, follow [Forgotten password](deployment.md#forgotten-password).

**Check session cookies:**
- Browser: Check Developer Tools > Application > Cookies
- Ensure the `id` session cookie is set after login
- If login returns 200 but `/v1/auth/me` returns 401 and the dashboard loops back to sign-in over plain HTTP, the browser is withholding the `Secure` cookie. Serve HTTPS or set `http.secure_cookies: false`; see [Secure session cookies](upgrading.md#secure-session-cookies)

### API Token Rejected

**Check the token is set:**
```bash
test -n "$PREFIXD_TOKEN" && echo "token is set"
```

**Test authentication:**
```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
  curl -K - --fail-with-body --silent --show-error http://localhost/v1/health/detail
```

The error names the cause:

| Response | Cause | Fix |
|----------|-------|-----|
| 401 `malformed API token` | Not `prefixd_` and 43 base64url characters, such as a value from the removed `PREFIXD_API_TOKEN` | Create a token with `prefixdctl tokens create` |
| 401 `invalid API token` | No token has that secret | Check the client's copy; secrets cannot be retrieved later |
| 401 `API token revoked` or `API token expired` | The token was revoked or reached `expires_at` | Rotate: create a new token and update the client |
| 403 `API token is bound to POP ...` | The token's `pop` is another controller's | Use a token for this POP, or one with no POP |
| 403 on a read or a manual rule | An ingest token reaches only the ingest routes | Use an operator token; a blackhole or source-only manual request needs an Admin token or session |
| 401 `send exactly one Authorization header` | Two `Authorization` headers, such as a proxy's `Basic` beside a client's token, or `user:password` in the URL beside a token | Send only the token; do not add a second header in front of prefixd |
| 403 on token management, operators, passwords or preferences | Token management needs an Admin session; operator create/delete, directory accounts, password changes and preferences need a signed-in session; reading `/v1/operators` needs Admin | Use the required session or `prefixdctl` |
| 503 `credential store unavailable` | The controller could not read PostgreSQL | Check the database, not the token |

`http.auth.mode` must be `credentials`; `none` ignores tokens and `mtls` does not
consult them. A Bearer header replaces the session, so a request that sends both
acts as the token.

### Dashboard Signs In, Then Everything Returns 401

**Symptoms:** Sign-in succeeds, then every dashboard request, including
`/v1/auth/me`, returns 401; logging out appears to do nothing.

**Cause:** something between the browser and prefixd adds an
`Authorization: Bearer` header, usually an identity proxy such as oauth2-proxy
with `--set-authorization-header`, nginx `auth_request` forwarding
`Authorization`, or Traefik forward-auth. prefixd treats any Bearer header as an
API token and removes the session cookie before it loads the session, so the
proxy's token gets 401 and the session is never used. A logout sent with that
header ends no session.

**Fix:** stop forwarding the proxy's `Authorization` header to prefixd. See
[Bearer headers from identity proxies](upgrading.md#bearer-headers-from-identity-proxies).

### CORS Errors (Dashboard)

**Symptoms:** Browser console shows CORS errors.

Open the dashboard through nginx at `http://localhost` so API requests and
WebSockets use the same origin. Port 3000 is an internal service, not a second
public entrypoint in the supplied Compose stack. For a custom split-origin
deployment, review the [HTTP configuration](../reference/configuration.md)
and ingress rather than bypassing the proxy.

---

## Performance Issues

### Slow Event Processing

**Check metrics:**
```bash
# Run from the trusted container/management network
curl -s http://prefixd:8080/metrics | grep prefixd_http_request_duration
```

**Common causes:**

| Symptom | Cause | Fix |
|---------|-------|-----|
| High DB latency | Slow queries | Add indexes, vacuum |
| High GoBGP latency | Network issues | Check connectivity |
| Rate limiting | Too many events | Increase limits |

### High Memory Usage

**Check active mitigations:**
```bash
curl -s http://localhost/v1/stats | jq '.total_active'
```

**Reduce memory:**
1. Lower `quotas.max_active_global`
2. Reduce TTLs
3. Clean old data from database

### Database Growth

**Check table sizes (PostgreSQL):**
```sql
SELECT relname, pg_size_pretty(pg_total_relation_size(relid))
FROM pg_stat_user_tables
ORDER BY pg_total_relation_size(relid) DESC;
```

**Clean old data:**

This keeps active mitigations, pending withdrawals, recent history and audit logs.
Old terminal mitigations referenced by legacy announcement rows remain for review.
Events referenced by retained mitigations, whose `outcome_mitigation_ids` names a
retained mitigation, or that belong to a signal group remain available for
correlation, detector unbans and incident history. Reports of unended attacks
stay. An unban decision report stays so a late repeat reuses its stored targets,
deferred rules and kept rules. Events that a pause still in force recorded, or
whose pause record is missing, remain for the review before resume. A paused event
is deleted only when every linked pause has ended, so an old event that a resend
turns into `paused` while the transaction runs is kept.

Reports of attacks that one of your own addresses sent
([outgoing reports](../reference/api.md#outgoing-reports)) stay for 90 days
if they were stored at schema 42 or later, and 7 days otherwise. They
name addresses of your customers, so choose a shorter time where your rules on
personal data ask for one.

Deleting a report also forgets its event ID: a later resend of a deleted ban
event ID is handled as a new event and can create a rule, which no SQL guard can
prevent.

<!-- database-retention-prune -->
```sql
BEGIN;
DELETE FROM withdrawal_requests AS request
USING mitigations AS mitigation
WHERE request.mitigation_id = mitigation.mitigation_id
  AND request.completed_at < NOW() - INTERVAL '7 days'
  AND mitigation.status IN ('expired', 'withdrawn')
  AND mitigation.updated_at < NOW() - INTERVAL '7 days';

DELETE FROM mitigations AS mitigation
WHERE mitigation.status IN ('expired', 'withdrawn')
  AND mitigation.updated_at < NOW() - INTERVAL '7 days'
  AND NOT EXISTS (
    SELECT 1 FROM withdrawal_requests AS request
    WHERE request.mitigation_id = mitigation.mitigation_id
  )
  AND NOT EXISTS (
    SELECT 1 FROM flowspec_announcements AS announcement
    WHERE announcement.mitigation_id = mitigation.mitigation_id
  );

DELETE FROM events AS event
WHERE event.ingested_at < NOW() - CASE
    WHEN event.sent_pps IS NOT NULL THEN INTERVAL '90 days'
    ELSE INTERVAL '7 days'
  END
  AND event.unban_target_ids IS NULL
  AND event.unban_kept_ids IS NULL
  AND event.unban_deferred_ids IS NULL
  AND event.unban_deferred_operation_ids IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM mitigations AS mitigation
    WHERE mitigation.triggering_event_id = event.event_id
       OR mitigation.last_event_id = event.event_id
       OR mitigation.deferred_unban_event_id = event.event_id
       OR mitigation.mitigation_id = ANY(event.outcome_mitigation_ids)
  )
  AND NOT EXISTS (
    SELECT 1 FROM signal_group_events AS membership
    WHERE membership.event_id = event.event_id
  )
  AND NOT (
    event.attack_mode IS NOT NULL
    AND NOT EXISTS (
      SELECT 1 FROM attack_ends AS ended
      WHERE ended.event_id = event.event_id
    )
    AND NOT EXISTS (
      SELECT 1 FROM events AS ending
      WHERE ending.source = event.source
        AND ending.external_event_id = event.external_event_id
        AND event.external_event_id <> ''
        AND ending.action = 'unban'
        AND ending.unban_pop = event.ban_admission_pop
        AND ending.unban_target_ids IS NOT NULL
        AND prefixd_victim_inet(ending.victim_ip)
            IS NOT DISTINCT FROM prefixd_victim_inet(event.victim_ip)
        AND ending.ingested_at + INTERVAL '24 hours' >= event.ingested_at
    )
  )
  AND (
    event.outcome IS DISTINCT FROM 'paused'
    OR (
      EXISTS (
        SELECT 1 FROM automation_paused_events AS paused
        WHERE paused.event_id = event.event_id
      )
      AND NOT EXISTS (
        SELECT 1 FROM automation_paused_events AS paused
        WHERE paused.event_id = event.event_id
          AND NOT EXISTS (
            SELECT 1 FROM automation_controls AS control
            WHERE control.pop = paused.pop
              AND control.revision > paused.revision
          )
      )
    )
  );

DELETE FROM automation_paused_events AS paused
WHERE NOT EXISTS (
    SELECT 1 FROM events AS event WHERE event.event_id = paused.event_id
  );

DELETE FROM attack_ends AS ended
WHERE NOT EXISTS (
    SELECT 1 FROM events AS event WHERE event.event_id = ended.event_id
  );
COMMIT;
```

Run vacuum separately after the transaction has committed:

```sql
VACUUM ANALYZE;
```

---

## Reconciliation Issues

### Reconciliation Loop Errors

**Check logs:**
```bash
docker compose logs prefixd-rustbgpd 2>&1 | grep -i reconcil
```

**Common causes:**

| Error | Cause | Fix |
|-------|-------|-----|
| Speaker unreachable | Selected service/socket down | Check selected speaker logs and endpoint |
| Database error | Connection issue | Check PostgreSQL |
| Parse error | Unsupported FlowSpec format | Check selected backend, version and local rules |

### Unknown Local Rules

**Symptoms:** Speaker-local rules are absent from prefixd's desired inventory.

Compare the selected speaker's local inventory above with all relevant mitigation
pages, statuses, POP ownership and pending cleanup. Reconciliation reports unknown
rules; it does not delete them because it cannot establish their owner. Another
controller or operator may have installed them. Do not clear the RIB wholesale.
Check [speaker ownership](upgrading.md#speaker-ownership-upgrade) and verify
individual removals on the original speaker and receiving router.

---

## WebSocket Issues

### Dashboard Not Updating in Real-Time

**Check WebSocket connection:**
- Browser: Developer Tools > Network > WS
- Look for connection to `/v1/ws/feed`

**Common causes:**

| Symptom | Cause | Fix |
|---------|-------|-----|
| No WS connection | Not logged in | Login first |
| Connection drops | Network issues | Check for proxies |
| No updates | Backend not emitting | Check prefixd logs |

**Test WebSocket manually:**
```bash
# Requires wscat (npm install -g wscat)
wscat -c ws://localhost/v1/ws/feed -H "Cookie: session=..."
```

---

## Log Analysis

### Enable Debug Logging

In Compose, change `environment.RUST_LOG` to `debug` for the selected controller
in `docker-compose.yml`, then recreate that controller:

```bash
docker compose --profile rustbgpd up -d --no-deps --no-build prefixd-rustbgpd
```

With the shipped systemd unit, add this line to `/etc/default/prefixd`, then run
`sudo systemctl restart prefixd`:

```text
RUST_LOG=debug
```

This file overrides the `RUST_LOG` in the unit. A drop-in from
`sudo systemctl edit prefixd` with `Environment=RUST_LOG=debug` under `[Service]`
also works, unless `/etc/default/prefixd` sets `RUST_LOG` too.

The Compose file and the systemd unit both set `RUST_LOG`, which replaces
`log_level`, so changing only `log_level` does nothing there. Where `RUST_LOG` is
unset or blank, use:

```yaml
observability:
  log_level: debug
```

Setting `debug` also restores PostgreSQL NOTICE messages and
[library warnings](../reference/configuration.md#observability) that clients can
cause without limit, so restore the previous value when you are done. To keep only
the NOTICE messages, use the full filter in the
[logging filter reference](../reference/configuration.md#observability) with
`sqlx::postgres::notice=info` instead of `warn`.

### Key Log Messages

**Successful flow:**
```
INFO event accepted event_id=... victim_ip=203.0.113.10
INFO mitigation created mitigation_id=... action=police
INFO flowspec announced nlri_hash=...
```

**Rejection:**
```
WARN guardrail rejected error="quota exceeded: customer acme has 10 active"
```

**GoBGP issue:** `GoBGP AddPath failed: Unknown` identifies the operation
and gRPC code. Check the GoBGP daemon's log at the same time for the full
diagnostic. The controller omits remote messages because they can contain
secrets. Check the speaker's local RIB before retrying a change.

### Audit Log Queries

Audit entries are stored in PostgreSQL. Use **History → Changes** in the dashboard or
`GET /v1/audit` with an authorized session or an operator token:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$PREFIXD_TOKEN" |
  curl -K - -fsS 'http://localhost/v1/audit?limit=100' | jq '.entries[]'
```

Use `next_cursor` to retrieve additional pages; see the
[audit API reference](../reference/api.md#list-audit-entries).

---

## Emergency Procedures

### Withdraw All Mitigations

Pause detector input first. Use the authenticated dashboard or CLI to withdraw
the affected mitigations with an explicit reason, reviewing every page and any
pending or escalated intent. Check durable pending cleanup and verify removal
on the selected speaker and receiving routers before declaring the incident
cleared. Check [pending cleanup](upgrading.md#pending-withdrawals-and-rollback); clearing
the speaker's RIB directly bypasses withdrawal intent and allows the controller
to reannounce eligible desired rules.

### Stop All New Mitigations

Pause detector input. Before changing an enforced deployment to `mode: dry-run`,
withdraw active intent, drain pending cleanup on the original speaker and verify
its local state. Dry-run does not delete previously enforced rules or acknowledge
their pending deletions. Follow the [mode-change guidance](upgrading.md#pending-withdrawals-and-rollback),
then restart the selected controller after updating its main configuration.

### Force Database Reconnection

```bash
# Restart prefixd
docker compose --profile rustbgpd restart prefixd-rustbgpd
```

---

## Getting Help

1. **Check logs first** - Most issues are visible in logs
2. **Enable debug logging** - More detail when needed
3. **Check metrics** - `/metrics` endpoint shows trends
4. **Audit log** - Complete history of all actions
5. **GitHub Issues** - Report bugs with:
   - prefixd version
   - GoBGP version
   - Router vendor/version
   - Relevant logs
   - Steps to reproduce
