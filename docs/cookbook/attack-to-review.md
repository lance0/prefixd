# Walk an attack from report to review

Follow one detector report from arrival through a rule, an extension, a
withdrawal and the next morning's review. The last section shows a withdrawal
that stays pending and a speaker that is down.

**When this is you:** an attack has arrived, or you are rehearsing the operator
path before one. The detector sends a report with its own token; the operator
reads the result, extends the rule while the attack lasts, withdraws it when it
ends and checks the record afterwards.

**Proven by:** the [dated attack walkthrough receipt](../reference/qualification/attack-to-review-2026-12-23.md)
ran every command on an image built from main on that date and the
`rustbgpd` Compose profile, with the [FRR lab overlay](../how-to/frr-lab.md) as
the receiving peer. It covers controller and speaker state, export to a peer
and withdrawal recovery.
The lab peer records BGP updates and does not filter traffic, and the receipt
does not show a router enforcing a rule.

## Start

Start from a fresh stack as in the [quickstart](../tutorials/quickstart.md),
with the [FRR lab overlay](../how-to/frr-lab.md) so the FRR lab peer is
Established. With a router of your own, use that peer instead of the overlay
and skip the FRR commands.

The page needs a release newer than v0.30.0, whose `prefixdctl` has no
`events list` or `audit list`. Before that release,
[build both images from the checkout](../tutorials/quickstart.md#build-from-source):
keep the two exported image names and use `--pull missing` in the `up` command
below.

```bash
scripts/compose-bootstrap.sh env rustbgpd
echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.lab.yml' >> .env
docker compose --profile rustbgpd up -d --pull always --no-build
scripts/compose-bootstrap.sh rustbgpd
docker compose exec frr vtysh -c "show bgp neighbors 192.0.2.2" | grep "BGP state"
```

The second bootstrap run creates the Admin account at a password prompt and
writes two tokens: the detector token in `.prefixd/fastnetmon.token`, bound to
source `fastnetmon`, and the operator token in `.prefixd/cli.token`. The
detector token can post events and nothing else. The CLI commands below run
inside the controller with that operator token on stdin.

The FRR command prints `BGP state = Established`. The sample inventory owns
`203.0.113.10` and `203.0.113.11` as the DNS service of `cust_example`.

## 1. A detector report arrives

Send one event as the detector would, with the scoped detector token. `curl`
reads the header from stdin, so the token stays off the command line:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/fastnetmon.token)" |
  curl -sS -K - -X POST http://localhost/v1/events \
    -H 'Content-Type: application/json' \
    -d '{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","source":"fastnetmon",
         "victim_ip":"203.0.113.10","vector":"udp_flood","bps":5000000000,
         "confidence":0.9,"top_dst_ports":[53]}' |
  tee event.json | jq '{event_id, status, mitigation_id}'
EVENT_ID=$(jq -r .event_id event.json)
MITIGATION_ID=$(jq -r .mitigation_id event.json)
```

A `202` response with `"status": "accepted"` and a `mitigation_id` means policy
and guardrails admitted a rule. `confidence: 0.9` meets the shipped single-source
threshold. If `event.json` also has `"announcement_outcome": "unconfirmed"`, the
rule is saved but the speaker did not confirm it; prefixd retries.
`awaiting_corroboration`, `accepted_no_mitigation` or `accepted_no_playbook`
means no rule was created. The first comes with a `reason`; for the others, read
the stored event's `outcome_reason` in step 2. See [ingest attack event](../reference/api.md#ingest-attack-event).

## 2. See the event, the rule and its lifetime

Read the stored event:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl events list --limit 5 < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl -f json events list --limit 1 < .prefixd/cli.token |
  jq '.[0] | {event_id, source, victim_ip, vector, outcome, outcome_mitigation_ids}'
```

The event's `outcome` is `mitigated` and `outcome_mitigation_ids` names the
rule. Now read the rule itself:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations list --status active < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations get "$MITIGATION_ID" < .prefixd/cli.token
```

The Mitigation detail shows the exact match (`udp dst 53`), action (`police` at
`5000000` bits per second), customer, reason, correlation group and expiry. The
shipped `udp_flood_police_first` playbook keeps it for 120 seconds and does not
require reported ports; here the report's port and the service's allowed ports
narrow the match. `Status: active` is prefixd's saved intent. It shows neither
that the speaker holds the rule, which step 3 checks, nor that a router enforces
it.

In the dashboard, **Reports** lists the event under **History**, **Live** shows
the active rule during the attack, and **Rules** shows the same match, action
and expiry on the detail page.

## 3. Check what the speaker holds and exports

Rustbgpd holds the rule as retained local intent:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl speaker list-routes < .prefixd/cli.token
```

On the FRR lab peer, the received FlowSpec table shows the same rule:

```bash
docker compose exec frr vtysh -c "show bgp ipv4 flowspec"
```

After one reconciliation pass (30 seconds by default), prefixd reads rustbgpd's
per-peer export evidence. Read the rule again with the CLI:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations get "$MITIGATION_ID" < .prefixd/cli.token
```

The `Export:` line names when export was read, how many Established peers have
the rule in their outgoing BGP table (Adj-RIB-Out), and each peer that does not
with its reason. With the lab overlay or a connected router peer, it reports
`the rule is in the outgoing table (Adj-RIB-Out) of 1 of 1 Established peers`.
That means rustbgpd put the route in that peer's outbound BGP table. It does not
mean the peer received or accepted it, installed it or enforces it. FRR's
received table shows a BGP speaker took the update, still without dataplane
filtering; prefixd never observes router installation or traffic.

Without an Established peer, as on the plain quickstart stack before a router
is configured, `prefixdctl status` is `degraded` with
`flowspec_export_unexported` and `no_established_peer`, and `mitigations get`
reports the rule in the outgoing table (Adj-RIB-Out) of `0 of 0` Established
peers. That means no peer was sent the rule.

## 4. Extend the rule while the attack lasts

The sample rule ends 120 seconds after the report. A new report of the same
attack renews it; without one, extend it before it expires. An expired rule
cannot be extended, so in a rehearsal send the report again if the two minutes
have passed. Request 600 seconds of remaining lifetime and record why:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations extend "$MITIGATION_ID" \
  --ttl-seconds 600 --reason "attack continues" < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations get "$MITIGATION_ID" < .prefixd/cli.token
```

The command reports `Lifetime: extended`, the previous expiry and the saved
expiry. The rule keeps its match, action, rate and ID; no second rule is
created and no speaker add or delete is sent. An existing later expiry is an
explicit no-op. The **Rules** detail page provides the same action as **Extend
lifetime**. See [extend a mitigation](../how-to/extending-mitigations.md).

## 5. Withdraw it when the attack ends

Withdraw with a reason:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations withdraw "$MITIGATION_ID" \
  --reason "attack is over" < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations get "$MITIGATION_ID" < .prefixd/cli.token
```

`Withdrawn mitigation <id>` and `Status: withdrawn` mean deletion completion was
saved. Confirm that the rule is gone from the speaker and the peer:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl speaker list-routes < .prefixd/cli.token
docker compose exec frr vtysh -c "show bgp ipv4 flowspec"
```

`speaker list-routes` reports `No local FlowSpec rules observed.`, not an unread
error, and FRR prints `No BGP prefixes displayed, 0 exist`. A `202` answer or a nonzero
`prefixdctl` exit is described in [when something is stuck](#7-when-something-is-stuck).

## 6. The next morning: audit, address history and the incident report

Read the rule's audit trail, newest first:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl audit list --target-type mitigation \
  --target-id "$MITIGATION_ID" < .prefixd/cli.token
```

The entries are `withdraw`, `extend` and `create` for this mitigation ID. The
`create` entry names the detector token, rule scope, action and TTL. The
`extend` entry records the authenticated operator token, reason, requested TTL
and old and new expiry. The `withdraw` entry records the operator token, reason
and original operation ID.

The address history API returns events, mitigations and inventory context for
one address:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/cli.token)" |
  curl -sS -K - http://localhost/v1/ip/203.0.113.10/history |
  jq '{ip, customer, service,
       events: (.events | map({event_id, source, vector, bps, confidence})),
       mitigations: (.mitigations |
         map({mitigation_id, status, action_type, created_at, expires_at}))}'
```

The incident report is markdown for a ticket or handoff:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/cli.token)" |
  curl -sS -K - 'http://localhost/v1/reports/incident?mitigation_id='"$MITIGATION_ID"
```

It contains the summary, chronological timeline, host events, mitigation
matches, actions and durations, and the audit trail. It identifies saved intent
and leaves router enforcement unobserved.

In the dashboard, **Changes** is the audit log, **Reports** lists every event
and its outcome, **Rules** keeps the mitigation, and **History → One address**
combines reports and rules for an address and has the **Incident report**
button.

## 7. When something is stuck

These two cases share one recovery: prefixd keeps durable state and retries;
starting the speaker lets reconciliation finish. To see both, create two rules,
then stop the speaker:

```bash
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/fastnetmon.token)" |
  curl -sS -K - -X POST http://localhost/v1/events \
    -H 'Content-Type: application/json' \
    -d '{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","source":"fastnetmon",
         "victim_ip":"203.0.113.10","vector":"udp_flood","bps":5000000000,
         "confidence":0.9,"top_dst_ports":[53]}' |
  tee pending.json | jq '{event_id, status, mitigation_id}'
PENDING_ID=$(jq -r .mitigation_id pending.json)
printf 'header = "Authorization: Bearer %s"\n' "$(cat .prefixd/fastnetmon.token)" |
  curl -sS -K - -X POST http://localhost/v1/events \
    -H 'Content-Type: application/json' \
    -d '{"timestamp":"'"$(date -u +%Y-%m-%dT%H:%M:%SZ)"'","source":"fastnetmon",
         "victim_ip":"203.0.113.11","vector":"udp_flood","bps":5000000000,
         "confidence":0.9,"top_dst_ports":[53]}' |
  tee keep.json | jq '{event_id, status, mitigation_id}'
KEEP_ID=$(jq -r .mitigation_id keep.json)
docker compose stop rustbgpd
```

### A withdrawal that stays pending

Withdraw the first rule while the speaker is down:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations withdraw "$PENDING_ID" \
  --reason "attack is over" < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations list --status withdrawing < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations get "$KEEP_ID" < .prefixd/cli.token
```

The withdraw command exits nonzero and says the withdrawal is pending, names the
`operation_id` and says prefixd retries until completion. The response is `202`,
not a completed withdrawal. `mitigations list --status withdrawing` shows
`withdrawal pending since` with the original actor and reason. The other rule
stays `active`: the controller still holds its saved intent.

prefixd saved the withdrawal intent, actor, reason and operation ID before
calling the speaker. It retries the same delete on later passes with those
original values and never re-announces, replaces or reopens the pending rule.
It does not record a `withdraw` audit entry until deletion completes.

Do not create a second rule, delete the rule on the speaker by hand, edit the
database or withdraw again to force completion. Repeating the withdrawal while
it is pending returns `202` with the same operation metadata. The operation
completes as `withdrawn` even if the rule's TTL passes meanwhile. The other rule
has no such operation: start the speaker within its 120-second TTL, or it
expires and is not announced again.

### A speaker that is down

While the speaker is stopped, `prefixdctl status` is `degraded`: it reports
`peer_observation_failed` and `daemon_observation_failed`, shows
`Pending withdrawals: 1`, and names the error from the unread speaker.
`lease_renewal_failing` joins the reasons if the speaker stays down long enough
for a lease renewal to fail. The two mitigations remain stored intent, not proof
that any rule is installed. `prefixdctl speaker list-routes` exits nonzero
because the local inventory could not be read; an unread speaker is not an
empty one.

prefixd does not invent a second rule or clean up unknown state while the
speaker is unreachable. It keeps retrying observations, expiry and
reconciliation. On rustbgpd, a stopped speaker forgets its rules; when it
returns, the next pass re-announces each active, unexpired rule held by prefixd.
The log records `repairing local announcement` with reason `missing` for that
rule. A rule that expired while the speaker was down is withdrawn, not
re-announced.

Start the speaker and allow one reconciliation interval (30 seconds by
default):

```bash
docker compose start rustbgpd
```

Then confirm both outcomes:

```bash
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations list --status withdrawing < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations get "$PENDING_ID" < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl mitigations get "$KEEP_ID" < .prefixd/cli.token
docker compose exec -T -e PREFIXD_TOKEN_FILE=/dev/stdin prefixd-rustbgpd \
  prefixdctl speaker list-routes < .prefixd/cli.token
```

The pending rule is `withdrawn` and absent from the speaker; the other is
`active` and present again. If the pending rule stays withdrawing past several
reconciliation passes, check
[docker compose logs](../reference/cli.md#commands) for the controller and
speaker, then follow
[withdrawal recovery](../reference/speaker-backends.md#withdrawal-recovery).
If the speaker was restarted, its session and the exported rule also return
within one reconciliation pass.

As with a pending withdrawal, do not delete or add rules on the speaker by hand.
That bypasses the recorded operation, and the controller and speaker then
disagree about who owns a rule.

## Stop

```bash
docker compose --profile rustbgpd down
```

Remove `.prefixd` with the database when tearing down with `--volumes`, as the
[quickstart](../tutorials/quickstart.md#stop-and-start-the-stack) notes.
