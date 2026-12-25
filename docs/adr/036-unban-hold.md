# ADR 036: Hold detector unbans that FlowSpec blinds

## Status

Accepted. Proposed 2026-12-11 and accepted 2026-12-11; implemented 2026-12-14. Extends [ADR 003](003-fail-open-ttl.md),
[ADR 012](012-playbook-policy-engine.md) and the unban amendments of
[ADR 034](034-source-bound-api-tokens.md#amendment-unban-by-victim). It keeps
the immutable withdrawal intent of
[ADR 027](027-blackhole-mitigations.md) and the reconciliation model of
[ADR 011](011-reconciliation-loop.md).

Amended 2026-12-20: expiry can also be completed by the one-second expiry
check, through the same withdrawal path.

## Context

On many routers a FlowSpec action runs before NetFlow, IPFIX or sFlow samples
the packet. The M3AAWG
[FlowSpec best practices](https://www.m3aawg.org/flowspec-BP) (section VI)
describe the result: the attack is "incorrectly detected as stopped as soon as
the Flowspec rules are installed". One fix they suggest is to "continue the
DDoS mitigation for a fixed amount of time that is longer than the average
length of an attack".

In prefixd the cycle runs like this today:

1. A detector ban creates a mitigation with the playbook step's TTL.
2. The rule drops the attack, so the detector stops seeing it and sends an
   unban.
3. `handle_unban_with_selection` in `src/api/handlers.rs` selects the
   source's live mitigations for the victim. It commits immutable withdrawal
   intent with the unban's replay record (`begin_unban`), then makes one
   bounded delete per rule. Nothing compares the unban with the time since
   the ban or with the remaining TTL.
4. The attack returns. The next ban finds no owner, so it creates a new
   mitigation and a new announcement.

Each round costs a speaker add and delete, router TCAM or PFE programming, and
one detection interval with the victim unprotected. Detectors that resolve as
soon as a rate falls, such as Alertmanager rules and generic webhooks, flap
fastest.

FastNetMon's `unban_only_if_attack_finished` does not prevent this. In the
Community source snapshot `2436f447` that
[ADR 029](029-upstream-blackholing.md) inspected, the unban watchdog waits
until `ban_time` (1900 seconds by default) has passed. It then calls
`attack_is_finished` on FastNetMon's own host counters. Those counters come
from the same sampled traffic that FlowSpec hides, so a blinded attack looks
finished and the unban is sent at `ban_time`.

`timers.quiet_period_after_withdraw_seconds` is parsed in
`src/config/settings.rs` and documented as a quiet period before
re-announcing a destination, but no code reads it. Its documented behavior
would also lengthen the unprotected gap after a withdrawal.

## Decision

### 1. Mechanism: a hold from the latest ban, enforced through TTL expiry

Every detector ban that creates or extends a mitigation sets
`unban_hold_until = min(ban time + hold_seconds, expires_at)`.
(The [2026-12-24 amendment](#amendment-2026-12-24-hold-through-a-renewed-ttl)
replaces this formula and the column name.)

When a detector unban selects a live mitigation:

- **After the hold** (`now >= unban_hold_until`, or no hold): the unban
  withdraws at once, as today.
- **Inside the hold:** the unban persists no withdrawal intent. In one
  transaction under the lifecycle mutex and row lock, it sets
  `expires_at = min(expires_at, unban_hold_until)` and records `deferred_by`
  on the mitigation. `deferred_by` holds a new operation ID, the unban event
  ID, the source, the actor type, the actor, the reason and `deferred_at`. The
  same transaction writes the unban's replay record and an `unban_deferred`
  audit entry. The unban then answers `unban_deferred`.

From then on the existing TTL expiry path in
`src/scheduler/reconcile.rs` (`expire_mitigations`) withdraws the rule. It
already handles the deadline, restart, fence handover, standby, the
lifecycle mutex, `RetryPolicy::Durable` and ambiguous deletes.

The hold runs from the ban, not from the unban. A detector that already waits
before unbanning sends its unban after the hold, and prefixd withdraws at once
(section 6).

### 2. Attribution and the operation ID

When expiry ends a mitigation with `deferred_by` set, it builds the
withdrawal request from `deferred_by`, not as a TTL expiry. The request
reuses the stored operation ID, actor type, actor, reason and
`detector_source`, with `terminal_status: withdrawn`. The completion audit,
`prefixd_mitigations_withdrawn_total{reason="detector_unban"}` and the
`mitigation.withdrawn` alert therefore match an unban that withdrew at once.
`prefixd_mitigations_expired_total` does not count it.

`deferred_by` can only be set inside the hold, which lowers `expires_at` to
`unban_hold_until`. A mitigation with `deferred_by` set therefore always
expires at the deferral deadline, and attribution never depends on which of
two deadlines came first.

The operation ID is assigned when the unban is deferred. That keeps the ID
from the moment the withdrawal was decided. This fits the immutable-withdrawal
rule because `deferred_by` is a decision, not withdrawal intent. Nothing has
been sent to the speaker, so a later ban may still clear it. The immutable
request exists from the moment expiry persists it, before any RPC. Its rule,
target, actor, reason and operation ID then stay fixed through every retry.

### 3. What clears or overrides a deferral

- **A detector ban that extends the mitigation** restores the TTL, because
  `extend_ttl` takes the later expiry. It also clears `deferred_by` and sets a
  new `unban_hold_until`. No speaker call is made. A ban from another source
  that extends the mitigation does the same: another detector still sees the
  attack.
- **`POST /v1/mitigations/{id}/extend`** clears `deferred_by` in the same
  `UPDATE` that raises the operator's expiry. It leaves `unban_hold_until`
  unchanged, because an extension is not a ban. An extension that would not
  raise expiry writes nothing today (`extended: false`), so it leaves the
  deferral in place.
- **Both clearings** write an `unban_deferral_cleared` audit entry in the same
  transaction. The entry carries the deferred `operation_id`, the
  `unban_event_id`, the clearing actor (the re-ban's detector or the
  operator) and `cleared_by` (`ban` or `operator_extend`).
- **A ban refused by `max_lifetime_seconds`** changes nothing. `deferred_by`
  stays, and the rule expires at the hold deadline.
- **A lowered horizon is not restored by a short re-ban.** A re-ban whose
  `now + ttl` is at or before the lowered `expires_at` clears `deferred_by`
  but leaves expiry unchanged. The rule then expires at the hold deadline as
  an ordinary TTL expiry. This is intended: the new ban's own TTL governs, as
  it would for any extension.
- **Earlier operator extensions are not protected.** An operator extension
  made before the deferral is lowered with everything else. This is intended,
  and no worse than today: without a hold, the same unban withdraws at once.
  The operator can extend again, which clears the deferral.
- **Operator single and bulk withdrawal** (the dashboard, both
  `/v1/mitigations` withdraw routes and `prefixdctl mitigations withdraw`) are
  unchanged. They withdraw at once with their own actor, reason and new
  operation ID. Every other non-expiry withdrawal is unchanged as well,
  including the safelist rechecks, ownership loss found by inventory recheck
  and admission retire. A mitigation that reaches a terminal status ends its
  deferral with it; no other row needs resolving. The shared completion audit
  (`WithdrawalRequest::audit_entry`) adds `superseded_deferral` with the
  deferred `operation_id` whenever the finished row still has `deferred_by`
  from another operation. Every published deferral operation ID therefore
  ends in exactly one of three audit entries:
  - a `withdraw` that carries it as its own `operation_id`;
  - a `withdraw` that names it in `superseded_deferral`;
  - an `unban_deferral_cleared`.

### 4. Repeats and replays

The `min()` makes a repeated unban idempotent:

- **A second unban inside the hold**, with any event ID, finds `deferred_by`
  already set. It keeps the first deferral and its operation ID, records its
  own replay record and event outcome, and answers `unban_deferred`.
- **An unban after the hold** that finds `deferred_by` set, before
  reconciliation has expired the row, completes the deferral's withdrawal
  with the stored identity instead of minting a new one.

`begin_unban` stores `unban_deferred_ids` on the unban's event row, in the
same transaction as `unban_target_ids`: the targets this event deferred or
found already deferred. A resend of the unban event ID makes no fresh
selection. It is looked up before planning and again inside the commit
transaction, under the replay key's advisory lock and before any write. If the
second lookup finds a stored decision, the new plan is discarded and the stored
decision answers, unless this controller has lost its fence since it took the
lifecycle mutex: it then answers `503`, and the controller that holds the fence
answers the resend (section 5). A resend checks each stored target in order and
applies the first rule that matches:

| Target state | Replay result |
| --- | --- |
| Terminal | Done |
| Pending withdrawal request | Retried, as today |
| Active, not listed in this event's `unban_deferred_ids`: an immediate target with no recorded intent, or a record from before this change | `409`, as today, even if a later unban has deferred the mitigation |
| Active with `deferred_by` set, naming any event | `unban_deferred`; nothing changes. A second unban's replay can name the first event |
| Active with no deferral | Reclaimed by a ban or operator extension, the only writes that clear a deferral; skipped without error |

The replay rule reads only stored target sets. It does not use timestamps,
which come from two clocks (section 8), or the event outcome, which is per
event and can be missing after a crash.

The response status is `unban_deferred` when any target is deferred,
`no_active_mitigation` when the unban selected nothing, and `withdrawn`
otherwise. A failed immediate delete still returns `503` with its
intent pending. A mixed unban therefore keeps retrying its immediate targets,
and a replay after a re-ban answers without a `409` loop.

### 5. Bounds

- **Never past the TTL.** The hold only ever lowers `expires_at`. It cannot
  extend a mitigation past `max_ttl_seconds`, `blackhole.max_ttl_seconds` or
  `max_lifetime_seconds`. The lowered expiry shows in the API and dashboard,
  which is intended: it is when the rule will be withdrawn.
- **Lease.** Lowering `expires_at` can only lower the lease keeper's
  `renew_until` ([ADR 003](003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)).
  A rustbgpd `leased_flowspec` rule is still withdrawn within one lease after
  prefixd stops. The commit and the lower bound belong to one detached task
  that holds the lifecycle mutex, so a client that disconnects cannot separate
  them. The task gives the transaction five seconds. The repository marks the
  point at which it sends `COMMIT`. A failure before that point wrote nothing, so
  the original bound stays. A failure or timeout after it leaves the outcome
  unknown, so the keeper assumes that the deferral landed. The next successful
  inventory read replaces that bound and restores the original one if the
  transaction rolled back. Until such a read, the keeper can stop renewing at the
  hold deadline although the rule keeps its original TTL. That ends protection
  early and never extends it. The bound is
  always the latest expiry among the owner's leased rules, so a deferral never
  shortens renewal for another rule.
- **Fence epoch.** An unban records the controller fence's loss epoch when it
  takes the lifecycle mutex, and checks it again immediately before `COMMIT`,
  before it answers from a stored decision, before it completes each withdrawal,
  immediately before it commits an outcome, before it audits a refusal and
  before it answers. An expiry or repair pass
  records the epoch before it reads its inventory, and checks it after it takes
  the mutex and, when it persists a withdrawal, immediately before `COMMIT`.
  Losing the fence in between stops the work, even if the same process has taken
  it back. The unban answers `503` and records no outcome. Intent it had already
  committed stays pending for the controller that holds the fence. The epoch is
  not checked again during a speaker call, its probes or its retry delays.
- **One read deadline.** An unban's replay lookup, target selection and
  ownership reads share one five-second deadline while it holds the lifecycle
  mutex. No speaker change runs under that deadline.
- **Never added after its deadline.** A rule's TTL starts when its row is
  created. A new route or a repair that reaches its deadline during the last
  read before the add is not sent, and expiry ends the row.
- **Controller outage.** The ADR 003 caveat still applies. GoBGP rules and
  unleased rustbgpd rules need the running controller to expire. If
  prefixd stops during a hold, those rules stay installed until it returns or
  the speaker drops them, even though the detector has already unbanned.
  Without a hold the same unban would have withdrawn them at once.
- **Standby during a database outage (limitation).** A standby renews the same
  owner's lease up to the expiry it last read, and it reads once per
  `timers.reconciliation_interval_seconds` (30 by default). If the active
  controller commits a deferral and the database goes down before the standby's
  next read, the standby keeps the rule's original expiry as its bound. The
  same holds for the active controller if a commit it gave up on lands after a
  later inventory read. The rule can then outlive the hold deadline, but the
  bound is never later than the original TTL, as if the unban had not arrived.
  The ADR 003 margin and one lease still follow that bound, with or without a
  hold: with a 60-second lease and the default interval, rustbgpd removes the
  rule at most 120 seconds after the original TTL. The ADR 003 owner-wide rule
  also still applies, so another leased rule with a later expiry keeps the
  lease alive longer. prefixd does not coordinate bounds between controllers.
- **Detector and manual mitigations.** Manual creation sets no hold. A
  detector ban that extends a manual rule (owners are matched by rule) sets
  one, but detector unbans never select manual mitigations, so the hold has no
  effect there.

### 6. Detector interaction

prefixd does not need to know whether a detector dampens. The hold is a
minimum lifetime since the latest ban, so the effective delay is the longer of
the detector's wait and the hold, never their sum.

- **FastNetMon** sends its unban no sooner than `ban_time` after the ban and
  does not repeat a ban for a host it has already banned. With a hold at or
  below `ban_time`, its unban withdraws at once.
- **A detector that resolves at once,** such as Alertmanager, is held for the
  full hold.

### 7. Configuration

- **`timers.unban_hold_seconds`** is the global default: `0`, off. Like every
  `timers` key it is restart-only: a reload reports it in `restart_required`
  (`src/state.rs`). It must be at or below the effective FlowSpec TTL cap,
  `guardrails.max_ttl_seconds` or else `timers.max_ttl_seconds`.
- **`unban_hold_seconds` on a playbook** overrides the global value for that
  playbook, including `0` to turn the hold off. Playbooks hot-reload. The
  value must be at or below the first step's `ttl_seconds`, the only step
  that runs. For a blackhole step, `blackhole.max_ttl_seconds` also caps it.
  Startup, reload and `PUT /v1/config/playbooks` refuse a larger value and
  name the playbook.
- **An inherited global value above a step's TTL** is not refused. The
  `min(…, expires_at)` cap means it holds until expiry. Startup, reload and
  `prefixd --check` warn and name each such playbook.
- **Timing.** The hold is resolved at ban time and stored as
  `unban_hold_until`, so a change applies to later bans only. (Since the
  [2026-12-24 amendment](#amendment-2026-12-24-hold-through-a-renewed-ttl), the
  column is `unban_hold_requested_until` and holds the uncut time.)

The hold is off by default. Whether a router samples before or after FlowSpec
is a platform fact prefixd cannot observe, and on a platform that samples
first a hold only delays the withdrawal of a false positive. The FastNetMon and
detector guides tell operators to enable the hold after a lab test shows
blinding, as M3AAWG recommends. Leaving the hold off needs no configuration
change. The upgrade itself does need operator action, with or without a hold:
migration 028 is one-way and every controller on the database stops for it. See
the [upgrade guide](../how-to/upgrading.md#v0291--0300).

`timers.quiet_period_after_withdraw_seconds` moves to the removed-keys table.
A configuration that sets it fails to load with a message naming the key. This
needs an upgrade note.

### 8. Clock

Hold decisions and expiry must use one clock that tests control. `AppState`
and the reconciler gain an injectable clock, `Clock::now()`, with a system
implementation in production. The following use it instead of `Utc::now()`:

- ban admission and `Mitigation::extend_ttl`, which takes `now`
- the unban hold check
- `expire_mitigations` and the `now` it binds in `expired_mitigation_inventory`
- `reconcile`
- the owner check in `validate_withdrawal_owner`

Expiry already binds a Rust timestamp rather than SQL `NOW()`, so the
due-check uses the injected clock.

Operator extension is the one exception and keeps the database clock. Its
write (`extend_flowspec_lifetime` in `src/db/repository.rs`) reads
`clock_timestamp()` after `SELECT … FOR UPDATE`, so a rule that expired while
the lock was awaited is not revived. It also decides the new expiry from that
exact sample, so a backward wall-clock step cannot shorten the existing
horizon. A Rust timestamp would be taken before the lock wait and reopen that
race. In production both clocks are the system clock. Tests of the operator
path use real time and assert only its effect on `deferred_by` and expiry;
they never combine it with fake-time deadlines.

### 9. Schema, retention and compatibility surfaces

A new numbered migration adds nullable columns to `mitigations`:

- `unban_hold_until`
- `deferred_unban_operation_id`
- `deferred_unban_event_id`
- `deferred_unban_source`
- `deferred_unban_actor_type`
- `deferred_unban_actor`
- `deferred_unban_reason`
- `deferred_unban_at`

It also adds a nullable `events.unban_deferred_ids UUID[]` (section 4).

A `CHECK` constraint requires the `deferred_unban_*` columns to be all set or
all null. Adding nullable columns rewrites no row. Adding the `CHECK` does
not rewrite `mitigations`, but it scans the table under `ACCESS EXCLUSIVE`,
which blocks every other read and write of it until the migration commits. The
migration's `lock_timeout` bounds only the wait for that lock, not the scan. The
upgrade note says so. There is no new table.

`deferred_unban_*` stays on terminal rows as retention history. The API
exposes `deferred_by` only while the mitigation is active, and returns null
afterward; the audit log keeps the record. The retention prune in `docs/how-to/troubleshooting.md` keeps an event referenced
by a retained mitigation's `deferred_unban_event_id`, as it already does for
`triggering_event_id` and `last_event_id`, so the unban's replay record
outlives its deferral.

Compatibility surfaces, each with reference documentation, tests and a
CHANGELOG entry:

| Surface | Change |
| --- | --- |
| Mitigation JSON (`GET /v1/mitigations`, `GET /v1/mitigations/{id}`, WebSocket `mitigation`) | Adds `unban_hold_until` and `deferred_by` (`{operation_id, event_id, source, deferred_at}` while active, otherwise null). `expires_at` drops to the hold deadline on deferral |
| Ingest `status` (`/v1/events`, batch, `/v1/signals/*`) | New value `unban_deferred`. The Alertmanager and webhook result structs keep their single `mitigation_id` (the first target); the full list is in the event's `outcome_mitigation_ids` |
| Event outcomes | New `unban_deferred`. It is write-once, so it stays `unban_deferred` after the rule is withdrawn; the mitigation's status is authoritative. An older controller reads it as `not_recorded` |
| Audit log | New action `unban_deferred` (detector actor; `operation_id`, `source`, `unban_event_id`, `hold_until`). New action `unban_deferral_cleared` (clearing actor; `operation_id`, `unban_event_id`, `cleared_by`). The completion `withdraw` entry adds `deferred_at` for a deferred unban, and `superseded_deferral` when another operation ends a deferred row |
| Metrics | New counter `prefixd_unbans_deferred_total{pop}`. Completion counts in `prefixd_mitigations_withdrawn_total{reason="detector_unban"}`. No `source` label, to keep cardinality bounded |
| WebSocket | No new frame type. Deferral and clearing broadcast `mitigation_updated` |
| Configuration and its API | New `timers.unban_hold_seconds` and playbook `unban_hold_seconds`; `GET /v1/config/settings` drops `quiet_period_after_withdraw_seconds` |
| Database schema | The `mitigations` columns, their `CHECK`, and `events.unban_deferred_ids` |

Documentation and code that enumerate unban statuses or event outcomes and
must change together:

- `docs/reference/api.md`: the unban statuses for ingest, the event-outcome
  table and the Alertmanager result statuses
- `docs/how-to/detectors/generic-webhook.md`: "Unbans report their outcome"
- the result-status doc comments in `src/api/handlers/signals.rs`, including
  the Alertmanager unban arm
- the `outcome` filter description in `src/api/handlers.rs`
- `EVENT_OUTCOMES` in `frontend/lib/api.ts` and the outcome labels in
  `frontend/components/dashboard/status-pill.tsx`

Detectors that parse `status` must accept `unban_deferred`. The shipped
`scripts/prefixd-fastnetmon.sh` only logs `status` and branches on the HTTP
code and `mitigation_id`, so it needs no change. Alerts are unchanged.

## Alternatives considered

- **A separate `unban_deferrals` table completed by reconciliation.**
  Rejected. It duplicates the deadline, durability, restart, fence, retry and
  ambiguous-delete handling that TTL expiry already has. It also needs a
  resolution vocabulary written by every withdrawal path, and its partial
  unique index gives a repeated or replayed unban no defined answer.
- **Exponential backoff on repeated bans of the same canonical rule.**
  Rejected. It acts only after a flap has happened, so the first unprotected
  interval still occurs. It also needs flap history across terminated
  mitigations of the same `scope_hash`, plus a reset rule. A fixed hold `H`
  with detection interval `D` leaves a sustained blinded attack unprotected
  for `D / (H + D)` of the time, and operators lower that fraction by raising
  `H`. Backoff can be added later from stored history.
- **A delay counted from the unban (`unban time + H`).** Rejected. It stacks
  with a detector's own wait, so FastNetMon's unban at `ban_time` would be held
  for `ban_time + H`.
- **Ignore detector unbans and let the TTL expire.** Rejected as the only
  behavior, because it removes the fast path for a false positive. An operator
  who wants it sets the hold equal to the step TTL.
- **Reuse `quiet_period_after_withdraw_seconds`.** Rejected. It is unused, and
  its documented meaning suppresses re-announcement, which lengthens
  exposure.

## Consequences

**Positive:**

- A blinded attack keeps its rule for at least the hold instead of one
  detection interval, with no extra speaker mutations.
- Detectors that already wait are unaffected while the hold is at or below
  their wait.
- Deadline handling, restart, standby and retry reuse TTL expiry unchanged.

**Negative:**

- A false positive from a fast-resolving detector stays installed for up to
  the hold unless an operator withdraws it.
- A sustained attack the detector cannot see still flaps once per hold.
- During a controller outage, an unleased rule under a hold outlives the
  detector's unban.
- The schema, ingest status, event outcomes, audit, metrics and configuration
  change, and `quiet_period_after_withdraw_seconds` is refused.

## Test plan

Tests drive the injected clock and order interleavings explicitly; they never
sleep.

1. **Ban, unban, ban under a controlled clock.** With a 300-second hold: a ban
   at `t`, then an unban at `t + 10`, is deferred. A ban at `t + 40` extends,
   clears `deferred_by`, restores the TTL and writes `unban_deferral_cleared`
   with the deferred operation ID and the re-ban's actor. The mock announcer
   records one add and no delete.
2. **Deferred and audited, with the boundary.** An unban inside the hold
   answers `unban_deferred`, records the outcome, writes the audit entry,
   counts the metric, and leaves the rule active with `expires_at` equal to
   `unban_hold_until`. Reconciliation at `hold_until - 1s` does nothing. At
   `hold_until` it withdraws once.
3. **Expiry attribution.** That withdrawal carries the deferral's operation
   ID, actor, reason and `detector_source`, counts
   `withdrawn_total{reason="detector_unban"}` and not `expired_total`.
   Negative control: with the attribution branch removed, the same test must
   fail on a `TTL expired` system request.
4. **Manual withdrawal inside the hold.** It withdraws at once with the
   operator's actor, reason and a new operation ID, and its audit names the
   deferred operation ID in `superseded_deferral`. No later pass sends a
   second delete.
5. **Never past `max_ttl_seconds`.** With a hold longer than the remaining
   TTL, `expires_at` never increases. A playbook override above the step TTL
   and a global value above the effective cap are refused. Negative control:
   with the `min(…, expires_at)` cap removed, the test must fail.
6. **Negative control for the hold.** With the hold set to `0`, the same ban,
   unban, ban sequence produces three speaker mutations: add, delete, add.
7. **Repeats and replay.** These cases cover each replay rule in order:
   - A second unban with a new event ID inside the hold keeps the first
     operation ID and lists the target in its own `unban_deferred_ids`. Its
     replay answers `unban_deferred` while the first event's deferral stands.
   - A mixed replay, with one target past its hold and pending and one
     deferred, retries the first and answers `unban_deferred`.
   - A replay after a re-ban or operator extend cleared the deferral skips
     that target and answers without `409`.
   - A replay of an immediate target that is active with no pending request,
     or of a record without `unban_deferred_ids`, still answers `409`.
8. **Edges.** A ban refused by `max_lifetime_seconds` leaves `deferred_by`.
   A re-ban whose `now + ttl` falls before the lowered expiry clears it and
   then ends as an ordinary TTL expiry. An operator extend, run on real time,
   clears it and writes `unban_deferral_cleared` with the operator as actor.
   A terminal row returns `deferred_by: null`. A restart after a missed deadline withdraws with
   detector attribution before repair. A standby does nothing. A delete that
   times out stays pending under the deferral's operation ID. Every ingest
   path (`/v1/events`, batch and each `/v1/signals/*` adapter that unbans)
   defers the same way.

These are controller tests. Whether a router drops traffic before export is
router evidence and needs a dated receipt for each platform.

## Open questions

- Does IOS XR 7.7 with FlowSpec `local-install` drop matched traffic before
  NetFlow export on the line cards in use? The answer decides whether the
  pilot enables the hold and how long to set it. It needs a lab capture of
  export records while a discard rule is installed and after it is removed.
- Should holds apply to detector blackholes? This design allows a hold on a
  blackhole playbook, because RTBH can blind sampling too, but no platform
  has been qualified.

## Amendment 2026-12-24: Hold through a renewed TTL

The cap in §5 still applies: an unban must never buy another second of
protection. Applying it once at ban time loses part of an inherited hold
when [an open attack](045-open-attacks.md) earns another TTL. With a
300-second hold and a 120-second step, renewals at 60 and 120 move expiry
to 240. An unban at 130 defers withdrawal until 240. It cannot grant the
remaining 60 seconds.

Store the latest ban time plus its resolved hold, or null for zero.
A ban that renews the earned rule while a larger playbook waits sets it
from the earned playbook. Automatic renewal and operator extension leave
that timestamp alone. Neither starts a new hold.

Report `unban_hold_until` as the earlier of that timestamp and current
`expires_at`, or null when off. Use the same calculation under the row
lock. Before that deadline, defer until then and set expiry to it. At or
after it, do not defer. Keep the ban timestamp plus hold intact. A true
operator extension clears the deferral as in §3; only a fresh unban can
use the remaining hold. Renewal cannot move a deferred expiry. Lease
bounds still follow expiry alone.

Migration 040 renames `mitigations.unban_hold_until` to
`unban_hold_requested_until`. Keep old deadlines as written until another
ban sets one. The original duration cannot be recovered from a clipped
deadline. Stop all controllers sharing the database for the upgrade.
An older binary refuses the newer schema.
