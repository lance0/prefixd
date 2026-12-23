# ADR 045: Keep an attack open until its detector ends it

## Status

Proposed 2026-12-22. Design only. Nothing here is built.

## Context

A ban creates a rule with a TTL. The rule lives until an unban, a person or the
TTL ends it. Two gaps follow. Both were measured on 2026-12-22 with the mock
database and speaker and a controlled clock.

**A repeat is ignored.** A firing Alertmanager alert made a 120-second rule. The
same alert after 60 seconds answered `duplicate` and left the expiry alone. After
125 seconds it answered `duplicate` again, with no rule active. Four FastNetMon
JSON repeats with one `attack_uuid` each answered `409 duplicate_event`. An
alert refused with `quota_exceeded` stayed a duplicate after the quota was free.

**A single report is forgotten.** FastNetMon Community reports an attack once and
is silent until its ban ends. Its [sample `ban_time`][fnm-conf] is 1900 seconds;
the shipped `udp_flood` rule lasts 120. The customer is unprotected for about 30
minutes and nothing says so. Of 60 bans for one customer under the default
quotas, 20 got a rule. After 125 seconds no rule was active, and the free quota
was never used for the other 40.

### What each detector sends

| Detector | Start | Repeat while it lasts | End |
| --- | --- | --- | --- |
| FastNetMon Community 1.2.9, bundled script | One script call ([source][fnm-ban]) | None: a banned host is skipped, for [IPv4][fnm-skip4] and [IPv6][fnm-skip6] | One script call ([source][fnm-unban]) after `ban_time`, on a [60-second check][fnm-loop]. IPv4 [waits for the attack to end][fnm-wait]; IPv6 [does not][fnm-wait6]. A manual ban [never ends by itself][fnm-manual] |
| FastNetMon Advanced, host JSON | `ban` with `attack_uuid` ([example][fnm-json]) | Optional [status updates][fnm-status]. Their `action` and `attack_uuid`: not known | `unban`; same `attack_uuid` in the published example |
| FastNetMon Advanced, total hostgroup | `ban` with `attack_uuid` ([example][fnm-json]) | Not known | `unban`, but the published pair has two different `attack_uuid` values. A live pair: not known |
| Alertmanager 0.35.1 | `firing` | Same fingerprint and `startsAt` after [`repeat_interval`][am-repeat], 4 hours by default, or when its group changes | `resolved`, [on by default][am-resolved]; kept for the next flush [until a notification succeeds][am-flush] |
| Kentik recipe | Active alarm (`kentik_published_fixture_builds_a_dry_run_rule_and_filters_cleared`) | Not known; the [vendor page][kentik] does not say | Filtered by the recipe (same test) |
| Wanguard 9 recipe | One webhook per anomaly (`wanguard_published_sample_builds_a_dry_run_rule`) | [Periodic Execution][wanguard]: every 5 seconds, or 5 to 60 for a Flow Sensor. Off in the recipe | The vendor has an expiry action; the recipe leaves it empty |
| Generic webhook, direct API | Set by the sender | Set by the sender | Set by the sender |

## Decision

An **open attack** is a stored ban from a source that reports ends. It opens with
the first report and closes at its end. While it is open, the active controller
keeps its rule alive in steps of the playbook TTL. A repeat changes nothing,
because the open attack already does the work.

### 1. Do not tell a repeat from a retry

No route carries a delivery ID, and a signed webhook body has no nonce.

| Route | Identity | A retry and a repeat |
| --- | --- | --- |
| `/v1/events`, batch | `event_id` from the sender | Look the same |
| Bundled FastNetMon script | Random ID per call, kept for its retries | Retry has the same ID; there is no repeat |
| `/v1/signals/fastnetmon`, host and hostgroup | `attack_uuid` | Look the same |
| `/v1/signals/alertmanager` | `fingerprint` and `startsAt` | Look the same |
| `/v1/signals/webhook/*` | `fields.source_id` | Look the same. Without an ID every delivery is new |

A report with a known ID therefore never moves a deadline. Its answer stays
`duplicate` or `duplicate_event`. A replayed webhook gains nothing: the maximum
age counts from the first report. A report with a new ID is a new report and
extends the rule as it does today.

### 2. What a repeat does

The table is for the same ID from a source that reports ends. For other sources
everything stays as it is today.

| State of the attack | The repeat | The open attack |
| --- | --- | --- |
| Rule live | Nothing | Already renews the rule |
| Rule ended by TTL | Nothing | Stays open; section 6 can create a rule |
| Rule withdrawn by a person | Nothing | Ended; never gets a rule again |
| Ended by an unban or resolve | Nothing | Ended |
| Refused for now: quota, new rules per minute, not in inventory, no playbook | Nothing | Stays open without a rule; section 6 tries again |
| Below its corroboration threshold | Nothing | Stays open and visible. Only a later report that passes the gate acts |
| Refused by another owner or by the speaker | Nothing | Stays open and visible; not tried again |
| Safelisted address | Nothing | Ended |
| Recorded during a pause | Nothing | Never opened |
| Outgoing only | Nothing | Never opened |

### 3. State, ends and maximum age

Three nullable columns on `events` hold the state: `attack_mode` (`enforced` or
`dry-run`; null means never opened), `attack_ended_at` and `attack_ended_by`. A
partial index covers open rows. The existing `outcome_mitigation_ids` links the
rules. The event `outcome` remains the first answer and is not rewritten. A
signal group cannot carry this: it closes when a rule is created, lasts 300
seconds and does not exist with correlation off.

The controller acts only on attacks of its own POP and mode. A dry-run attack
never becomes a real rule. An attack ends by the first of:

- **An unban or resolve**, in the transaction that stores it. It uses the
  selection of today: victim and vector for the same source, or the episode for
  Alertmanager and hostgroups. It also ends attacks that have no rule. A ban that
  arrives after its end does not open where both carry the same ID.
- **A person's withdrawal**, in its transaction. It ends each attack whose last
  live rule it removes, and each attack without a rule for the same victim and
  vector family. If other rules of the attack are live, they stay, but the attack
  gets no new rule.
- **A safelist entry** that covers the victim. The next reconciliation pass
  records it.
- **Resume after a pause**, in its transaction, for attacks without a live rule.
  This keeps the promise of [ADR 039](039-pause-automated-mitigations.md) that
  resume starts nothing. The pre-resume review lists them.
- **The maximum age**, 6 hours from the first report, configurable from 1 to 24.

Cloudflare reports that [90.6% of network-layer attacks end within 10
minutes][cloudflare]. Six hours outlasts nearly all of them and bounds a lost
unban to one working shift.

| Failure | Result |
| --- | --- |
| Lost unban | Rule stays until the maximum age. An unban of a later ban for the same victim ends both attacks |
| Detector restarts | FastNetMon keeps bans [in memory only][fnm-mem] and [exits without unbans][fnm-exit]. A continuing attack is reported again with a new ID; a finished one stays open until the maximum age |
| Controller restarts | State is in PostgreSQL. A rule with life left is renewed. An overdue one expires first and is never revived |
| Pause | No renewals. The rule ends at its TTL |
| Database outage | No renewals. The lease stops at the last stored deadline, as in [ADR 003](003-fail-open-ttl.md) |
| Standby | Reads and writes nothing here |

### 4. One setting per source

`reports_end: true` under `sources` in `correlation.yaml` says that the source
sends an end for each attack. It works with correlation off. "Reports once" or
"repeats" is not a setting, because section 1 makes the difference irrelevant.

The default in code is `false`: an upgrade changes no rule. The configuration
shipped to new installs sets it for `fastnetmon` and `alertmanager`. It stays off
for `fastnetmon-hostgroup` until a live pair shows one `attack_uuid`, and for the
Kentik and Wanguard recipes, which send no unban. A webhook adapter with the
setting must map `fields.source_id`. Turning it off stops renewals at once.

### 5. Renewal

The one-second expiry check renews a rule when at most half of its TTL step is
left. The new expiry is the earliest of now plus the current playbook TTL, the
first report plus the maximum age, and creation plus `max_lifetime_seconds`.
It never lowers an expiry and never moves one that has passed.

The transaction locks in the order of ADR 039 and checks again that the
attack is open, automation runs in the same pause revision, the victim has the
same owner and is not safelisted, and the enforced playbook still selects this
rule and TTL. If a check fails, the rule keeps its deadline. The signal gate is not
checked again: the rule already passed it.

One renewal is one `UPDATE` of one row: no new row, no audit entry and no speaker
call. A 120-second rule costs one write a minute. One check renews at most 20
rules, earliest expiry first, so the lifecycle lock is not held for long. Several
open attacks on one rule cause one renewal.

Renewal does not move `unban_hold_until`. A rule with `deferred_by` set is never
renewed: the unban ended its attack, and the hold of
[ADR 036](036-unban-hold.md) runs out as before. Manual rules keep the deadline a
person chose. Blackholes also keep their TTL, because they drop all traffic to
the victim; their attacks are recorded and shown.

### 6. An open attack without a rule

Each reconciliation pass looks at open attacks without a rule, in order of first
report. Rates are not a better order, since a detector that reports once
never updates them. A pass reads quotas once and tests at most 1,000 attacks
in memory, continuing where the last pass stopped. A refused test writes nothing.

At most five attacks per pass go through normal admission, with every guardrail
and a free lifecycle lock between them. That is 10 a minute of the default
30 new rules, so new bans keep room. `max_lifetime_seconds` counts from the first
rule of the attack. An attack waits while a withdrawal for its match is pending.

When an unban ends one attack while another open attack holds the same rule, the
rule stays. Deleting and adding it again is unsafe, because
[a late delete can remove the new rule](../../formal/rule-ownership/README.md).

An Operator can end an attack without a rule, with a reason and an audit entry.

### 7. What an operator sees

- Event JSON and the dashboard show open or ended, by what, whether a rule is
  live and why not. `GET /v1/events` filters on open attacks without a rule.
- `prefixd_open_attacks{pop,protected}` counts them. A failed read removes the
  series; it never reports zero.
- `attack.unprotected`, a warning, is sent when a rule ends while its attack is
  open or by its maximum age, and when a quota, another owner or the speaker
  refuses the rule. Each pass sends at most one per customer, with a count and up
  to ten attacks. A person's withdrawal, a safelisted address, a missing playbook
  and a missing corroboration send none.

### 8. A detector's own ban list

Not read. In FastNetMon Community, [`GetBanlist`][fnm-api] returns addresses
only: no attack ID, start or direction. Reading it also needs a client and a
trusted path into each detector. Reopen this if operators often see attacks end
at the maximum age, or if the API returns an attack ID and start time.

## Example: FastNetMon Community with its defaults

`ban_time` 1900, `udp_flood` TTL 120, lease 60, source set to `reports_end`.

| Case | What happens |
| --- | --- |
| Normal end | Ban at 0 seconds, rule until 120. Renewed at 60 until 180, then once a minute. FastNetMon unbans at about 1900 to 1960 if the attack is over, and the rule is withdrawn. If an IPv4 attack goes on, both continue |
| Lost unban | The script gives up after its retries. Renewals continue until 21,600 seconds. The rule ends and `attack.unprotected` names the maximum age |
| Controller restart | A rule has 60 to 120 seconds left. Back before the lease ends: no change. Later but before the deadline: the speaker has dropped the rule and reconciliation restores it. After the deadline: the rule expires, the alert is sent and section 6 creates a new one. An unban lost in the gap is the case above |
| Pause at 600 | The rule ends by 720 and the alert is sent. FastNetMon stays silent. Resume closes the attack; a person who wants protection creates a rule by hand |

## Slices

Every slice covers the mock and PostgreSQL, uses a controlled clock and explicit
interleavings, and has a negative control for each bar.

**0. Documentation and one check, now.** In the FastNetMon guide: until slice 2, set the TTL of
each FlowSpec playbook that FastNetMon uses to at least `ban_time` plus 200
seconds, so 2100 for the sample. Raise `timers.max_ttl_seconds`, and
`guardrails.max_ttl_seconds` if set, from 1800 to at least that value, and
`max_lifetime_seconds` if set. Raise `quotas.max_active_per_customer` (20) to the
number of addresses of one customer that can be under attack at once, times the
rules one ban can make (up to eight), then check the POP and global quotas and
the router's table. Raise `max_new_per_minute` (30) if more bans can arrive in a
minute. State the cost: a lost unban lasts the full TTL, and an IPv4 attack longer
than the TTL still loses its rule. In the starter kit: its `ban_time` is 20, so
120 seconds covers it; copying the file with a real `ban_time` needs the values
above.
A FlowSpec TTL above the cap makes the guardrail refuse every ban, and
`prefixd --check` does not notice. The guide's present 1900-second police example
has this fault under the default cap. The check must name the playbook and both
values, as it does for blackholes.
*Bar:* the check accepts the documented example and refuses it with the old cap.
A ban through the documented example creates a rule of 2100 seconds.

**1. Record, show and alert.** The columns, the setting, all ends of section 3,
the event fields and filter, the metric, the alert and the upgrade notes. No rule
changes.
- For the same input, rules, deadlines and speaker calls equal those of the
  previous release with the setting on and off.
- Every ingest route opens an attack once. A repeat, a retry and a replay write
  no row and move no time.
- Each end works with and without a rule. An unban racing its ban leaves no
  open attack, in both orders where they share an ID.
- Paused, outgoing-only and safelisted reports never stay open. An unban never
  ends another source's or POP's attack.
- The 60-ban case shows 40 attacks without a rule and sends one alert.
- A standby writes nothing. A failed read removes the metric.
- The migration runs on a filled 034 database, and its lock time is recorded.

**2. Renew live rules.** Section 5.
- One ban with TTL 120 keeps one rule for 1900 seconds, with at most one write
  per half TTL, no audit entry and no speaker call.
- The rule ends on time after an unban, a withdrawal, the hold, the maximum age,
  `max_lifetime_seconds`, a pause, a database outage and a lost fence.
- A withdrawal, unban, pause or safelist entry that commits before a waiting
  renewal wins.
- An expired rule is never revived. A manual rule and a blackhole never move.
- 500 rules at TTL 120 are renewed with none late, and the longest hold of the
  lifecycle lock is recorded.

**3. Create a rule for an open attack.** Section 6.
- The 60-ban case: as quota frees up, the other 40 get rules in order of first
  report, at most five per pass.
- 1,000 refused attacks write no rows and no audit entries over ten passes.
- Adding the victim to the inventory creates a rule within two passes.
- An attack ended in any way, or with a rule withdrawn by a person, never gets
  one. A new ban is not refused because of this work under the default limits.
- An unban of one of two attacks on a rule makes no speaker call.

## Alternatives and what is left out

- **Extend on every repeat.** Rejected: a retry and a replay would count as an
  attack, and it does nothing for a detector that reports once.
- **Guess a repeat from the time between reports.** Rejected: an Alertmanager
  retry can come minutes later.
- **Let silence close an attack.** Left out: no supported detector needs it. With
  "Message as body", Wanguard sends new IDs, which extend a rule today.
- **Only use a long TTL.** This is slice 0. It cannot cover an attack of unknown
  length, and it holds quota after a lost unban.
- **A new table.** Rejected: an open attack has the key and life of its event.
- **Reports refused before they are stored.** Left out: they have no event.
- **Hold blackholes, or let a corroborating signal create a rule.** Left out:
  each needs its own decision.

## Consequences

- A lost unban keeps a rule, and its quota, for up to 6 hours instead of one TTL.
  A police or discard rule on a finished attack can still hurt a customer. The
  dashboard and the maximum age limit this; a shorter age limits it further.
- Quotas fill sooner, because rules live as long as attacks.
- The migration adds nullable columns and an index to `events`, a busy table. It
  runs once, at start, and takes longer on a large history.
- Older controllers ignore the setting and let rules end at their TTL.

[fnm-conf]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon.conf#L46-L52
[fnm-ban]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L1265-L1280
[fnm-unban]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L1283-L1292
[fnm-skip4]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L1816-L1820
[fnm-skip6]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L1708
[fnm-loop]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L868-L890
[fnm-wait]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L766-L774
[fnm-wait6]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L838-L840
[fnm-manual]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon_logic.cpp#L749-L752
[fnm-mem]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon.cpp#L427-L430
[fnm-exit]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/fastnetmon.cpp#L2165-L2190
[fnm-api]: https://github.com/pavel-odintsov/fastnetmon/blob/v1.2.9/src/api.cpp#L11-L32
[fnm-json]: https://github.com/FastNetMon/fastnetmon-json-schema/tree/2a0f4bf1eab81d53611d3cc6a7a0217e20fa83d3
[fnm-status]: https://fastnetmon.com/docs-fnm-advanced/fastnetmon-advanced-callback-scripts/
[am-repeat]: https://github.com/prometheus/alertmanager/blob/v0.35.1/docs/configuration.md?plain=1#L319-L334
[am-resolved]: https://github.com/prometheus/alertmanager/blob/v0.35.1/notify/webhook/config.go#L28
[am-flush]: https://github.com/prometheus/alertmanager/blob/v0.35.1/dispatch/dispatch.go#L988-L997
[kentik]: https://kb.kentik.com/docs/notification-channel
[wanguard]: https://docs.andrisoft.com/wanguard/9.0/Configuration__Network__Policy__Response.html
[cloudflare]: https://blog.cloudflare.com/ddos-threat-report-2026-h1/
