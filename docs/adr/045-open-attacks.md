# ADR 045: Keep an attack open until its detector ends it

## Status

Accepted 2026-12-22. Slice 1 is built. Slice 2 includes the unban of §6 with
`rule_kept`, the playbook TTL check and admission by age. Slice 2 renewal,
`attack.ending`, the event detail fields, `prefixdctl` and the operator
documents are built; the dashboard update is not built, and 0.31 waits for it.

## Amendment 2026-12-23: renewing a shared rule

For slice 2, this replaces the TTL check in §4, the choice of renewal
step and the turn guarantee in §5, the last-writer and replay rules in
§6, and the display and warning rules in §7.

**Without `reports_end` on any source, nothing changes**, including
`prefixd --check` and replies to repeated unbans. Check a playbook TTL
against the maximum attack age only if a source with `reports_end: true`
can reach that enforced step.

**Shared rules.** Of the attacks that still qualify to renew the rule, use
the one with the latest stop. Break ties by shortest TTL, then lowest event
UUID. The rule's maximum lifetime still caps the result. An unban must
spare a rule another open or unknown attack lists, even if the sender of
the unban has `reports_end` off. For a rule outside the usual selection,
keep it unless the last report that wrote it has a stored end. Turning
off a source alone is not proof.

**Resends.** Old unbans and those decided with all sources off keep the
replay behavior of [ADR 036](036-unban-hold.md). For other unbans, repeat
the saved decision even after a settings change. Retry only a pending
delete from that decision.

**Warnings.** Show each rule's deadline, automatic stop and reason renewal
is blocked, without a renewal history. Warn once per unchanged stop when at
most 15 minutes remain and at least half the interval has passed (§7).
Report partial refusals and unknown answers separately, once per attack,
even when the rule is shared or its ending was already reported.

**Takeover.** The old controller can use its previous playbook until it
notices the lost database session, normally within about four seconds
([ADR 042](042-controller-fence.md)). Several one-second checks can fit
in that interval, each renewing up to 100 rules. Each decision grants at
most one TTL from that check. The database still checks pause, stored
ends, safelist, rule status and deadline. A commit already sent can land
later. Keep the same settings and playbooks on both controllers.

### For implementers

`begin_unban_plan` stores `unban_kept_ids`: NULL selects ADR 036 in
`read_unban_replay`; any array, even empty, selects §6. Never consult
today's settings on replay. `withdrawal_requests` has one row per rule,
so immediate targets need no extra ID. Save operation UUIDs alongside
`unban_deferred_ids` in the same order. A second unban can inherit the
first hold without its own audit entry. After a new ban clears that hold,
the same rule can have a different pending operation.

For renewal, take `Turn`, `mitigation_lock`, the POP's `automation_controls`
row `FOR SHARE`, then rule rows `FOR UPDATE` in ID order. Dashboard saves
need not take the mutex. After waits, hold the configuration read guards
in reload order (playbooks, correlation, inventory) through the decision.
Release them before waiting for commit. Check the original epoch with
`Turn::ensure` before sending commit, as in ADR 042. The lost-turn test
starts at detected loss, not at disconnection.

## Context

A ban creates a rule with a TTL. The rule lives until an unban, a person or the TTL
ends it. Two gaps follow. Both were measured on 2026-12-22 with the mock database
and speaker and a controlled clock.

**A repeat is ignored.** A firing Alertmanager alert made a 120-second rule. The
same alert after 60 seconds answered `duplicate` and left the expiry alone. After
125 seconds it answered `duplicate` again, with no rule active. Four FastNetMon JSON
repeats with one `attack_uuid` each answered `409 duplicate_event`. An alert refused
with `quota_exceeded` stayed a duplicate after the quota was free.

**A single report is forgotten.** FastNetMon Community reports an attack once and is
silent until its ban ends. Its [sample `ban_time`][fnm-conf] is 1900 seconds; the
shipped `udp_flood` rule lasts 120. The customer is unprotected for about 30 minutes
and nothing says so. Of 60 bans for one customer under the default quotas, 20 got a
rule. After 125 seconds no rule was active, and the free quota was never used for
the other 40.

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

An **open attack** is a stored ban from a source that reports ends. It opens when
its answer is recorded and closes at its end. While it is open, the active
controller keeps its live rules alive in steps of the playbook TTL. It never creates
a rule. An open attack without a rule is shown and alerted, and a person decides.

### 1. Do not tell a repeat from a retry

No route carries a delivery ID, and a signed webhook body has no nonce. On
`/v1/events`, the batch route and every `/v1/signals/*` adapter, a retry and a
repeat with the same ID look the same. Only the bundled FastNetMon script differs:
it has one random ID per call, and it never repeats.

A report with a known ID therefore never moves a deadline. Its answer stays
`duplicate` or `duplicate_event`, and a replayed webhook gains nothing, as long as
the first event is stored. A report with a new ID is a new attack and extends the
rule as it does today.

| State of the attack | Repeat with the same ID | Open attack |
| --- | --- | --- |
| Rule live | Nothing | Renews the rule |
| Rule ended by TTL | Nothing | Stays open without a rule |
| Ended by a person, an unban, a resolve or the safelist | Nothing | Ended |
| Refused (quota, rate, inventory, playbook, other owner, speaker) or below its corroboration threshold | Nothing | Stays open without a rule |
| Recorded during a pause, or outgoing only | Nothing | Never opened |
| Answer missing or `failed` | Without a rule, a retry can recover the ban, as today. With one, it is a duplicate | `unknown`, not open. A recovered ban counts from its first receipt |
| Report without an ID | Every delivery is new, as today | Never opened, or a replay could renew without limit |

### 2. State

Two nullable columns on `events` and a table of ends:

| Stored | Written |
| --- | --- |
| `attack_mode`: `enforced` or `dry-run` | With the ban, if its source has the setting, it has an ID and it is neither paused nor outgoing only. Null for all other events, also those from before the migration |
| `attack_rules_refused`: how many rules were refused | With the final answer |
| `attack_ends`: event, time and cause | At an end, as a new row. The earliest row counts, and nothing clears one |

**No end updates an event.** A repeated ban locks its event, so an `UPDATE` with a
stuck commit would hold up an answer. `attack_ends` has no unique constraint and no
foreign key: an insert waits for no other transaction, and none waits for it. The
cleanup of events also removes the ends of deleted events; a leftover row does no
harm.

**Open attacks are found by time.** None is open for more than 24 hours, the highest
maximum age, so each search reads only the newest part of a partial index on the
receipt time. A safelist entry has no POP, so the index has none either. The unban
with the ID of a ban is looked up by that ID for each attack, never by the address:
a flood can put thousands of attacks on one.

**No link table.** `outcome_mitigation_ids` already lists each rule that the ban
created or extended, written in the transaction that wrote the rule. No rule is
created later, so the list is complete once the answer is recorded.

| Stored row, with `attack_mode` and no end | State |
| --- | --- |
| Answer `mitigated`, `extended` or `dry_run`, also if some rules were refused | Open. It **holds** the rules in its list |
| Another final answer | Open. It holds nothing |
| Answer missing or `failed` | `unknown`. It holds nothing, and its rules keep their deadline |

After a lost commit reply, prefixd reads the row again and the stored row decides.
If it cannot be read, nothing is renewed, counted or alerted. A ban still being
processed is not `unknown`: it has the lifecycle lock until its answer is written.
The pass reads without that lock, then takes it only to read the bans without a final
answer again. If that fails or takes too long, those attacks are not known yet: the
pass logs a warning, omits the `unknown` count and records no end for those
attacks. It still counts answered attacks, but sends no alerts and keeps the
previous warning state until a complete read. The list uses what the last pass saw.

**Coverage is computed.** A rule is live if it is active, its deadline has not
passed and it has no pending withdrawal, whether or not the expiry check has run.
`all` means every linked rule is live and none was refused, `some` that at least one
is live, `none` that no rule is. Each live rule is renewed by itself, and `some`
never becomes `all` later. Coverage says what prefixd wants installed, not what a
router enforces.

**POP and mode.** A controller reads and writes only attacks whose
`ban_admission_pop` is its own, except for a safelist entry (section 3). The same ID
at a second POP stays a conflict, and an unban there ends nothing here. `mode`
changes only with a restart. Every read takes an attack of the other mode as ended,
from the first one on, and the next pass stores that end. Startup waits for no pass.

### 3. What ends an attack

A decision about an attack stores its end in its own transaction: both are stored or
neither. So undoing the decision a moment later cannot revive the attack. The other
ends follow from the mode, the setting and the age. Every read applies them at once,
and the pass stores them later.

| End | Stored with |
| --- | --- |
| Unban or resolve | The unban event. It uses the selection of today: source, victim, vector family and direction, or the exact ID for Alertmanager. It also ends attacks without a rule and those shown as `unknown`. A replayed unban ends nothing new |
| A person withdraws a rule | The withdrawal request, for each attack that has no other live rule |
| Safelist entry | The entry. The safelist has no POP, so this ends attacks at all POPs |
| Setting turned off | Nothing to store: every read applies it. Turning the setting **on** first stores an end for each attack still open from before, or it would revive them. That holds no lock that a ban needs; the change then checks the configuration again and starts over if it moved. It ends only what was received while the setting was still off, because another change can turn it on meanwhile. If an end cannot be stored, the change is refused. No other save waits for this or can fail because of it |
| Maximum age | Nothing to store: age counts from `ingested_at`, the controller's own receipt time |

After its count and its alerts, the pass inserts the ends that no row holds yet, in
transactions of at most 1,000, so that each fits its time limit on a slow database
too. A failed or stuck insert delays neither: the next pass does it again, and only
one runs at a time. **One gap remains.** An attack can reappear if the
controller changed its mode or setting or lowered the maximum age, stored no end in
that run, and was restarted with the old value.

An inventory change, a changed playbook or a pause does not end an attack. The rule
is not renewed while that lasts, and an expired rule never comes back.

**An end before its ban (amended 2026-12-23).** On every route, even with
`reports_end` off, a stored unban with a target list (including an empty one)
ends a ban of the same source, nonempty external ID, POP and canonical destination
if received no more than 24 hours before the ban. Use the original receipt on
retry. For a stored ban, an `attack_ends` row for that event caused by an
unban also counts, even when the detector used another ID or none. Other
causes do not say the detector saw the attack stop.
Read the end after deduplication on every admission pass, including after
a withdrawal wait. Skip the read for paused and outgoing-only reports.
Apply the result after prefix checks and before observing or evaluating policy.
Store `attack_already_ended` and its audit together. A resend gets the same
success. No attack opens, rule changes, signal counts or observer runs.

The lifecycle mutex orders admission against unban planning, but a canceled
COMMIT can outlive it. Ban dedup locks the ban event and reads control without
locking it. A miss holds no event lock and reuses that transaction. A retry
releases the event lock and starts another transaction. Both take the unban
replay lock and read the end with a fresh READ COMMITTED snapshot. Unban takes
replay before rules and its own event, never control. A ban write that needs
control takes it before rules or events; pause takes control then only its audit.
No path holds an event or control lock while acquiring replay, or an event lock
while acquiring control. A failed lookup stops admission with 503.

**Known limit.** If the first ban was never stored but its end was, recycling
its ID for the same destination within a day suppresses the new attack. Use a
fresh ID for each attack. The Community script uses separate IDs, so its end
cannot match a late ban. An unban with another ID or none shares no lock with the
ban, so a retry of a failed ban that runs while that unban's COMMIT is still in
flight can create a rule, which ends at its TTL. Closing this would make every
unban wait for ban events, which section 3 avoids. An unmatched total-hostgroup end is not stored;
`fastnetmon-hostgroup` cannot enable the setting until that changes and a live
pair shows one `attack_uuid`.

### 4. Maximum age and settings

`timers.open_attack_max_age_seconds` has `police` (default 6 hours) and `discard`
(default 1 hour), each from 1 to 24 hours. A police rule that outlives its attack
limits good traffic; a discard rule drops all of what it matches. [90.6% of
network-layer attacks end within 10 minutes][cloudflare], which says little about
one that still runs after an hour. Hence the warning in section 7.

The age is a hard stop for automatic work. A rule's stop is the latest of its
holders' receipt times plus the age for its action, or `max_lifetime_seconds` if
that comes first. No renewal passes it. The stop is checked when a deadline is
written: if the later holder then ends, the stop moves back, and the rule can
outlive it by less than one TTL. For a tracked ban first received in this request,
use the earlier of now plus the step TTL and first receipt plus the action's maximum
age, so processing time alone cannot refuse a new attack. For a stored retry,
check the full step TTL once after finding the rules to extend and before storing
anything. Use the existing action for an extension and the selected action for a
new rule. Skip refused rules. If any eligible deadline exceeds its limit, refuse
the whole retry; equality fits. Cap each accepted write at that limit, so only
processing time can shorten the TTL. A refused ban that renews a smaller installed
rule is not a holder, but its own receipt sets the age limit because it reports
the attack now; `max_lifetime_seconds` still applies.

The attack itself closes at the longer of the two ages, so a discard
that stopped after an hour stays visible. A person can still extend the rule by
hand.

`reports_end: true` under `sources` in `correlation.yaml` turns this on for one
source. It works with correlation off.

- A missing key means off, on every install. The configuration shipped to new
  installs has the key for `fastnetmon` and `alertmanager`. The Kentik and
  Wanguard recipes send no unban and leave it out.
- `prefixd --check` and authenticated health show the effective setting and ages
  for each source. The check also names `fastnetmon` and `alertmanager` when they
  have no key.
- The check refuses a playbook TTL longer than the age for its action, a
  corroborating source, `fastnetmon-hostgroup`, and a webhook adapter without
  `fields.source_id` or without an unban mapping. The check never rewrites a TTL.
- The upgrade notes say how to turn it on, and that Alertmanager needs
  `send_resolved: true`. prefixd cannot see that setting.

### 5. Renewal

The one-second check renews a rule when at most half of its TTL step is left. The
new deadline is now plus the current playbook TTL, or the rule's stop if that is
earlier. Check the minimum TTL on the playbook step, not on the time left to
the stop. A final renewal of a live rule may therefore leave less than the
minimum. It must still move the deadline forward. This exception does not
apply to a new rule or an operator extension.

**Order.** Controller turn, lifecycle lock, `automation_controls` and the POP's
speaker binding for share, rules by ID for update. After the last wait, one
statement reads the database clock and
checks everything again: turn held, automation not paused, deadline not passed, no
pending withdrawal, no deferral, a holder still open, setting on, not safelisted. The
lifecycle lock also covers inventory and policy: the rule must have the same customer,
and the enforced playbook must select the same match, action and rate for a holder.
The holder's attack type may differ from the rule's.
Adding or renaming a service alone does not stop renewal. A service selector
still has to match, and ports in the rule still have to agree. The signal
gate is not asked again.

**A late COMMIT.** These promises hold for the moment of that statement. An end that
was committed before it always wins, and every later renewal sees the end. The COMMIT
can land later, also after the old deadline or a lost turn. It cannot set a deadline
that the statement would not have allowed at its own time. The rule stays locked until
then. The events do not, so an end does not wait for a renewal, and the COMMIT can land
after it. A renewal also writes `updated_at`. An expiry that waited for the row then
finds it changed and leaves the rule until its new deadline.
After takeover with both processes still running, a withdrawal on the old
controller can return `409` if renewal changed the row; retry on the active controller.

**What remains:**

- A renewal whose COMMIT was sent before an end was committed can land after it. The
  deadline is at most one TTL step after the last check, so the rule ends at most one
  step after the end. An unban that selects the rule waits for its lock and is not
  affected. A reload, a playbook save, an inventory change, turning the setting off
  or a local safelist entry can also land after that check. The rule then keeps at
  most one old TTL. A pause takes the controls row exclusively and waits for the
  renewal to commit.
- A ban whose COMMIT of a new rule is still in flight when its unban decides creates
  that rule afterward. The attack has ended, so the rule is never renewed. An
  extension in flight is missed the same way if today's selection does not reach its
  rule: that rule also keeps its deadline.
- A safelist entry from another POP does not wait for this controller's lifecycle
  lock. It misses a ban whose event is not yet visible when its statement starts, also
  if that event commits before the entry. The attack can open, but no rule is renewed
  while the entry exists. If it is removed before the deadline, renewal goes on.
- The same holds for a ban insert that is in flight while its setting is turned off
  and on again.
- Two withdrawals by people, the first with its COMMIT still in flight, can each see
  the rule of the other as live. The attack then stays shown as open without a rule.

**Never renewed:** a blackhole, a rule a person created, a rule with `deferred_by`,
a rule past its deadline, and a rule with an old-format scope hash. Renewal is its
own write. The extension of today
clears a deferral and must not be reused.

**No route change.** A renewal sends no add and no delete, and writes no new row and
no audit entry: one `UPDATE` per half TTL. After the commit it raises the lease
bound the way an extension does. After an unknown commit it raises nothing until the
next successful read.

| | What a deadline means at the speaker |
| --- | --- |
| Leased (rustbgpd) | One lease covers all rules of the controller. In a database outage its renewal stops one margin after the latest deadline of the owner that the controller has observed. The margin is the larger of the lease and the reconciliation interval plus a third of the lease ([ADR 003](003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)). The speaker removes the rules within one more lease plus its RIB queue lag. A longer rule can therefore keep a shorter one installed. The observed deadline can be one from before a deferral, for example at a standby that could not read the lower one ([ADR 036](036-unban-hold.md#5-bounds)). It is never later than a deadline that the rule once had, so never past its stop at that time |
| Unleased (all GoBGP rules) | Nothing. If prefixd stops, the rule stays until prefixd returns and removes it, also past the maximum age |

**Scheduling.** A separate task checks renewal while the controller holds the
fence. It waits one second after each check, successful or not. Speaker reads
and a backlog of withdrawals cannot block this task for a whole pass. Expiry
and renewal can run in either order. Neither a rule past its deadline nor one
with a pending withdrawal can be renewed.

Selection has three seconds outside the lifecycle lock. It checks the longest
enforced first-step TTL for each action and rate, including split police rates.
If no rule is in its half-window, it reads no bans. If none can renew, it
takes no lifecycle lock. Otherwise it queues behind the current holder and
earlier waiters. After ten seconds it warns once without losing its place.
Loss of the turn or shutdown cancels the wait.

**Load.** Selection keeps up to 500 rules, earliest deadline first. Only
their IDs cross the wait. Under the lock, renewal rereads their links, checks
ownership against the whole POP and evaluates policy again. After more than
one second in the queue it drops the ID filter so rules that became due while
waiting compete for the same 500 places. It has 1.5 seconds
including 500 ms reserved for database connection release. Each transaction
takes up to 100 rules. Another starts only while less than 500 ms have passed
since lock acquisition. `FOR UPDATE SKIP LOCKED` leaves busy rows for a later
check. Each acknowledged batch updates the lease bound immediately.

The supported load is 1,000 renewable rules per POP at 60 seconds or more,
or 500 at 30 seconds. One uninterrupted call holding the lock longer than half
a rule's TTL can still cost it its renewal window, as can a backlog beyond
what one turn can commit.

### 6. Two attacks on one rule

An unban reads its rules, then takes the lock of its ID and the rules by ID. While it
waits, a COMMIT can link one more rule. With all locks held, a new statement therefore
reads the selection and the linked rules again. If there is a rule that is not locked,
the unban rolls back and starts over, because rules are locked in the order of their
IDs. All attempts share the time limit of today. If it runs out before the COMMIT is
sent, nothing is stored. The answer is then a retryable `503`.

The unban then ends its attacks. The ban with its own ID is one of them, whatever the
vector or direction of either is. In the same transaction it decides on each rule it
selects today, and on each other rule those attacks hold that the same source created:

- **Kept**, with its deadline, if another open or `unknown` attack lists it. A rule
  outside today's selection is also kept unless its last writer has a stored end, so
  the report that wrote it last keeps its TTL. An earlier report with a longer TTL can
  lose the rest of it, as today. The new answer is `rule_kept`.
- **Withdrawn or held** under [ADR 036](036-unban-hold.md) otherwise, as today. A
  pending withdrawal wins over all of this: it keeps its identity and is retried, also
  if it has already ended the attack that held the rule.

| Attacks end | Result |
| --- | --- |
| Same source, any order | Kept, then withdrawn or held |
| Creating source last | Not touched, then withdrawn or held |
| Creating source first | Kept, then not renewed; it ends at its deadline. An unban never withdraws a rule of another source |

A source without the setting holds nothing, as today. One unban can keep, hold and
withdraw different rules. It stores the kept ones in a new `unban_kept_ids`, beside
the two sets of today, so a replay gives the same answer whatever holds the rules by
then. The status of a replay comes from the three stored sets and is fixed. Today it
can change while a withdrawal finishes: under ADR 036 a replay of `unban_deferred`
answers `withdrawn` once the rule has ended or a new ban has reclaimed it. A replay
changes no attack and starts no new work. It retries the deletes that are pending, so
an error can be followed by a success.
`rule_kept` is the answer only if nothing was held or withdrawn.

### 7. What an operator sees

- Events and the dashboard show open, ended (and by what) or `unknown`, coverage,
  the reason, and the deadline and stop in UTC. `GET /v1/events/{id}` adds each
  live rule's `automatic_stop_at` and `renewal_blocked_reason`, and
  `prefixdctl events show` prints them. `GET /v1/events` filters on attacks that
  are `none` or `unknown`. A dashboard update for these fields follows separately.
  If renewal skips a busy row with `SKIP LOCKED`, `renewal_blocked_reason`
  stays absent. The next check can retry the same rule; contention changes
  neither its eligibility nor its automatic stop.
- `prefixd_open_attacks{pop,coverage}` counts them, with `unknown` as its own
  value. A failed read removes the series; it never reports zero.
- The pre-resume review of [ADR 039](039-pause-automated-mitigations.md) also
  lists open attacks whose rule ended during the pause: victim, vector, source,
  age, and the match, action and rate of the lost rule, ready for a manual one.
  Resume starts nothing. A rule past its deadline counts as ended.

| Alert | Sent |
| --- | --- |
| `attack.ending`, warning (slice 2) | One message per rule while its stop stays the same, never grouped. After a warning for a different stop, a return to the previous stop warns again when due. Text gives UTC to whole seconds, any reason renewal is blocked and what to do. The incident key uses the exact stop |
| `attack.unprotected`, warning | When an attack becomes `none`, has a partial refusal, or is `unknown` with or without a live rule. Not for a person's withdrawal, a missing playbook or a missing corroboration; `event.not_owned` covers inventory. Independent of `attack.ending` |

Each pass queues unprotected summaries first, then at most eight unsent
endings ordered by stop and rule ID. Each message names the remaining count
when more are due. With no ending subscriber, skip the outlook read. With
one, use its current action and deadline, skipping rules that disappeared.
An incomplete attack read skips both alerts. A failed outlook read skips only
endings and preserves their history; summaries need only the attack read.
Detail retries inconsistent reads once before `503`.

Warn when at most 900 seconds remain to the automatic stop and at least half
the interval to it has passed. Count from `created_at` even after the last
renewal. Only if renewal is blocked, count from `updated_at` instead. A
120-second blackhole warns after 60 seconds if the attack is still open.

If protection must continue, extend the live enforced FlowSpec rule by ID,
subject to current ownership, safelists, TTL bounds and total lifetime. The
attack age does not cap an operator extension. A second rule with the same
match would conflict. At the lifetime cap or for a blackhole, reassess after
withdrawal before admitting another rule. A simulation cannot be extended
and provides no protection.

`attack.unprotected` is one message per customer with a count and up to ten attacks.
The first is sent at once. More within five minutes wait for one summary, so a burst
across passes is not lost. It is not repeated for the same attacks; the metric
serves as the reminder. A confirmed scrubber diversion that matches the attack
holds it back until the diversion ends; see [ADR 030](030-scrubber-diversion.md#amendment-2026-12-24-diversions-and-open-attacks).
An attack counts as told once at least one destination took
the message into its queue. A failed send after that is not repeated. This state is in memory, so after a restart the first
complete read sends one message per customer again, under the same incident key. A
failed attack read sends nothing and forgets nothing.

## Example and failures

FastNetMon Community with `ban_time` 1900, police TTL 120 and lease 60:

| Case | Result |
| --- | --- |
| Normal end | Rule until 120 seconds, renewed at 60 and then once a minute. The unban comes at about 1900 to 1960 if the attack is over, and the rule is withdrawn |
| Lost unban | Warning at 5:45 hours, last deadline and attack close at 6:00, no second alert. The attack ends by `max_age`; a detector that still sees it must report it under a fresh ID or a person creates the rule by hand. The unban of a later ban for the same victim ends both attacks |
| FastNetMon restarts | It keeps bans [in memory only][fnm-mem] and [exits without unbans][fnm-exit]. A running attack gets a new ID; a finished one is a lost unban |
| Pause at 600 | Rule ends by 720, then the alert. FastNetMon stays silent. The review shows what to create by hand. After a shorter pause the live rule is renewed again |
| prefixd returns before expiry | If the lease lapsed, reconciliation can restore the still-live rule |
| prefixd returns after expiry | The expired rule is not added again. A still-open attack without another rule is shown as `none` and triggers `attack.unprotected` |

The FastNetMon guide recommends 600 seconds. Halfway through a full step,
a running controller has five minutes to recover from an interruption of
rule renewal. During a database outage, lease renewal remains subject to the
owner-wide bound in §5. If prefixd stops, rustbgpd removes leased rules within
one lease (60 seconds by default) plus RIB queue lag, regardless of TTL.
Unleased rules can outlive expiry on a running speaker until prefixd returns
and removes them.

The documented cleanup keeps events for 7 days, longer than any attack is open.
After that, a report with the same ID is new, as today.

## Slices

**0. Guide and check.** A playbook TTL that covers `ban_time`, the caps and quotas
that go with it, and a check that refuses a FlowSpec TTL above its cap. Separate
change.

**1. Record, show and alert.** Sections 2 to 4 and 7. It leaves out renewal, the
stop, `attack.ending` in all its cases, also for blackholes, `rule_kept`, and both refusals that depend on the age: a late
retry and a playbook TTL above it. The age only closes attacks for display. Bars:

- Turning the setting on or off does not change admission of a new ban. A
  matching end before its ban prevents the rule either way (section 3,
  amended 2026-12-23). An unmatched hostgroup end still stores nothing.
  A failed ban without a rule can recover unless its detector ended it.
- Each ingest route opens an attack once. A duplicate of a final answer writes
  nothing. A report without an ID opens none, on every route.
- Each end in section 3 survives its own undo before the next pass.
- A missing or failed answer, with and without a link, is `unknown`, before and after
  a restart. A lost commit reply gives the state of the stored row. A partly refused
  ban is open with `some`. A running ban and an old row are neither.
- An `unknown` attack with a 120-second rule is alerted before the rule ends.
- With the pass's commit stuck, or while another transaction holds the events, a ban,
  its repeat, an unban, a withdrawal and a safelist change answer as with the setting
  off.
- An expired rule not yet swept, or one with a pending withdrawal, is not live.
- With two POPs on one database, the same ID and different modes, neither closes,
  counts or alerts for the other.
- 60 refused reports for one customer over several passes give two messages, and a
  restart one more. A failed read sends none and removes the metric.
- A dashboard save keeps the setting. Check and health show it for every source.
- The one-way migration runs on a filled 034 database; its lock time is recorded.

**2. Keep live rules alive.** After shared unban decisions, admission limits
and the list of live rules, land these changes in order:

- **A. Models.** Check expiry against a saved version and a two-rule lease
  update across takeover. No runtime change.
- **B. Renewal.** Ship the policy decision, conditional write, scheduler
  and lease notification together. Prove the rule and load requirements below.
- **C. Operator view.** Show `automatic_stop_at` and `renewal_blocked_reason`,
  add `attack.ending`, update the dashboard and document operation and upgrades.
  The controller, CLI, event detail and documents are built. The dashboard
  lands separately. Do not release 0.31 between B and C.

Before B merges, the [lease model](../../formal/leases/README.md) must pass
both `just check-leases` and `just check-leases-deep`, and the
[attack model](../../formal/open-attacks/README.md) must pass (`just
check-open-attacks`, and `just check-open-attacks-deep` for larger bounds), with two
attacks, rules and sources, pause, restart, a safelist entry and an unknown commit.
No rule may be renewed after its end, stop or deadline, and no unban may shorten or
withdraw a rule that an open or `unknown` attack lists. Removing any one guard must
fail the model. Bars:

- One ban with TTL 120 keeps one rule for 1900 seconds: at most one write per half
  TTL, no audit entry, no add or delete.
- An unban, withdrawal, pause, safelist entry, setting or inventory change, or lost
  turn that commits while a renewal waits for a lock wins.
- A renewal whose COMMIT lands after the old deadline, before the expiry check has the
  row, keeps its rule until the new deadline, and the rule then ends. If an end commits
  while that COMMIT is in flight, the rule ends within one TTL step of the end.
- An unban that waits for a COMMIT that adds a rule decides on the new set. When its
  time runs out before the COMMIT is sent, it stores nothing and answers `503`.
- Each row of section 6 gives its result, also with a hold, a source without the
  setting and a restart in between.
- B extends the rule of A and prefixd stops before the answer of B is written. An end
  of A leaves the deadline alone, also with a shorter hold. A late answer of B does
  not reopen B after its own end.
- One unban that keeps, holds and withdraws gives the same answer on replay, also
  after the holders change, a held rule ends or a new ban reclaims it.
- No automatic write sets a deadline past the stop, and the warning comes first. A
  renewal never moves an expired, deferred or manual rule or a blackhole. A new ban can
  still extend an expired rule that is not yet swept, as today.
- A database loss right after a commit, a stale read and a lost lease end each
  leased rule within the bound of section 5. A test records what GoBGP keeps.
- The supported load holds with synchronized deadlines, a slow repair pass and a
  restart. Withdrawals and expiries are no later than without renewals, and the
  longest hold of the lifecycle lock is recorded.

Tests use the mock and PostgreSQL, a controlled clock, explicit interleavings and a
negative control for each guard.

## Left out

- **Create a rule later**, for a freed quota or an expired rule, or top up a partly
  refused ban. A [late delete](../../formal/rule-ownership/README.md) can remove the
  new rule, the address can have a new customer, and a rule that a person or a cap
  ended could return. A later decision needs a delete that checks the generation or
  a proven drain, durable links between attacks and rules, quota and rate refusals
  only, the same owner and policy, and an opt-in.
- **Renew blackholes.** They drop all traffic to the victim. The warning comes first.
- **Read a detector's own ban list.** [`GetBanlist`][fnm-api] in FastNetMon Community
  returns addresses only. Reopen this if many attacks reach the maximum age.
- **Extend on every repeat, or guess a repeat from its timing.** A retry and a replay
  would count as an attack, and a detector that reports once gains nothing.

## Consequences

- A lost unban keeps a police rule for up to 6 hours and a discard for up to 1. Both
  can hurt good traffic for that time.
- Rules live as long as attacks, so quotas fill sooner. Attacks refused by a quota
  stay without a rule until a person acts.
- `rule_kept`, the event fields, the metric and the two alerts are new public
  surfaces. Explicit alert filters must add the alerts.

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
