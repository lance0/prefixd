# ADR 036: Hold detector unbans that FlowSpec blinds

## Status

Proposed 2026-12-11. Extends [ADR 003](003-fail-open-ttl.md),
[ADR 012](012-playbook-policy-engine.md) and the unban amendments of
[ADR 034](034-source-bound-api-tokens.md#amendment-unban-by-victim). It keeps
the immutable withdrawal intent of
[ADR 027](027-blackhole-mitigations.md) and the reconciliation model of
[ADR 011](011-reconciliation-loop.md).

## Context

On many routers a FlowSpec action runs before NetFlow, IPFIX or sFlow samples
the packet. The M3AAWG
[FlowSpec best practices](https://www.m3aawg.org/flowspec-BP) (section VI)
describe the result: the attack is "incorrectly detected as stopped as soon as
the Flowspec rules are installed", and one suggested fix is to "continue the
DDoS mitigation for a fixed amount of time that is longer than the average
length of an attack".

In prefixd the cycle runs like this today:

1. A detector ban creates a mitigation with the playbook step's TTL.
2. The rule drops the attack, so the detector stops seeing it and sends an
   unban.
3. `handle_unban_with_selection` in `src/api/handlers.rs` selects the
   source's live mitigations for the victim, commits immutable withdrawal
   intent with the unban's replay record (`begin_unban`), then makes one
   bounded delete per rule. Nothing compares the unban with the time since
   the ban or with the remaining TTL.
4. The attack returns. The next ban finds no owner and creates a new
   mitigation and a new announcement.

Each round costs a speaker add and delete, router TCAM or PFE programming, and
one detection interval with the victim unprotected. Detectors that resolve as
soon as a rate falls, such as Alertmanager rules and generic webhooks, flap
fastest.

FastNetMon's `unban_only_if_attack_finished` does not prevent this. In the
Community source snapshot `2436f447` that
[ADR 029](029-upstream-blackholing.md) inspected, the unban watchdog waits
until `ban_time` (1900 seconds by default) has passed, then calls
`attack_is_finished` on FastNetMon's own host counters. Those counters come
from the same sampled traffic that FlowSpec hides, so a blinded attack looks
finished and the unban is sent at `ban_time`. The option only delays an unban
while the detector can still see the attack.

`timers.quiet_period_after_withdraw_seconds` is parsed
(`src/config/settings.rs`) and documented as a quiet period before
re-announcing a destination, but no code reads it. Its documented behavior
would also lengthen the unprotected gap after a withdrawal, the opposite of
what this problem needs.

## Decision

### 1. Mechanism: a minimum hold measured from the latest ban

A mitigation created or extended by a detector ban records
`unban_hold_until = min(ban time + hold_seconds, expires_at)`. Every ban that
extends the mitigation recomputes it. A detector unban that arrives before
`unban_hold_until` is deferred to that time instead of withdrawing. An unban
that arrives later withdraws at once, as today.

The hold runs from the latest ban, not from the unban. A detector that already
waits before unbanning therefore sends its unban after the hold has passed,
and prefixd withdraws immediately (section 6).

Alternatives considered:

- **Exponential backoff on repeated bans of the same canonical rule.**
  Rejected. It acts only after a flap has already happened, so the first
  unprotected interval still occurs. It also needs flap history across
  terminated mitigations of the same `scope_hash`, plus a decay or reset rule
  with its own restart semantics. A fixed hold prevents the first flap. With
  a hold `H` and a detection interval `D`, a sustained attack is unprotected
  for `D / (H + D)` of the time. Operators lower that fraction by raising `H`
  up to the step TTL. Backoff can be added later from the stored history
  without a schema change if a fixed hold proves insufficient.
- **Both.** Rejected for the same reasons: backoff's extra state buys little
  once a hold covers the detection interval.
- **A delay after the unban (`unban time + H`).** Rejected. It stacks with any
  delay the detector already applies, so FastNetMon's unban at `ban_time`
  would hold for `ban_time + H`.
- **Ignore detector unbans and let the TTL expire.** Rejected as the only
  behavior, because it removes the fast path for a false positive. An operator
  who wants it sets the hold equal to the step TTL.
- **Reuse `quiet_period_after_withdraw_seconds`.** Rejected. It is unused, and
  its documented meaning suppresses re-announcement, which lengthens exposure.
  The key is removed (section 5).

### 2. Bounds

- **Never past the TTL.** `unban_hold_until` is at most `expires_at`, and the
  hold never writes `expires_at`. A hold cannot extend a mitigation past
  `max_ttl_seconds`, `blackhole.max_ttl_seconds` or `max_lifetime_seconds`,
  because the existing guardrails already bound `expires_at`. When TTL expiry
  and a deferred unban are both due, the deferred unban completes first, so
  the record names the detector that asked for it.
- **Never past the lease.** The lease keeper's `renew_until` is derived from
  leased `expires_at` values ([ADR 003](003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls)).
  The hold does not change `expires_at`, so it does not change renewal. A
  rustbgpd `leased_flowspec` rule is still withdrawn within one lease after
  prefixd stops.
- **Only detector mitigations.** Manual mitigations have no hold
  (`unban_hold_until` is null), and detector unbans never select them today.

### 3. Operator path

Operator single and bulk withdrawal (`POST /v1/mitigations/{id}/withdraw`,
`POST /v1/mitigations/withdraw`, the dashboard and `prefixdctl mitigations
withdraw`) ignore any hold and withdraw at once. They keep their own actor,
reason and a new operation ID. The same transaction that persists the
operator's withdrawal request resolves the open deferral as `superseded`.
The safelist recheck resolves it the same way. TTL expiry never does: a
deferral is due no later than `expires_at`, and it completes first.

A deferred unban that reaches its deadline keeps its original identity. The
deferral is assigned an operation ID when it is recorded, and the withdrawal
request created at the deadline reuses that operation ID with the detector's
actor type, actor, reason and `detector_source`. The completion audit and
`prefixd_mitigations_withdrawn_total{reason="detector_unban"}` therefore match
an unban that withdrew immediately.

### 4. Audit, API and metrics

New state is visible in every surface that shows the mitigation:

| Surface | Change |
| --- | --- |
| Mitigation JSON (`GET /v1/mitigations`, `GET /v1/mitigations/{id}`, WebSocket `mitigation`) | Adds `unban_hold_until` (nullable timestamp) and `deferred_unban` (null, or `{operation_id, source, requested_at, hold_until}`) |
| Ingest response (`/v1/events`, batch, every `/v1/signals/*` adapter) | New `status` value `unban_deferred` when at least one target was deferred. `mitigation_ids` lists every target, withdrawn or deferred |
| Event outcomes | New write-once outcome `unban_deferred`, filterable through `outcome`. An older controller reads it as `not_recorded` |
| Audit log | New actions `unban_deferred` (detector actor; details `operation_id`, `source`, `unban_event_id`, `hold_until`) and `unban_deferral_canceled` (actor of the ban or withdrawal that resolved it; details `operation_id`, `resolution`). Completion uses the existing `withdraw` action with the deferral's `operation_id` and a `deferred_at` field |
| WebSocket | No new frame type. Deferral and cancellation broadcast `mitigation_updated`; completion broadcasts `mitigation_withdrawn` |
| Metrics | New counters `prefixd_unbans_deferred_total{pop}` and `prefixd_unban_deferrals_resolved_total{pop, resolution}`, where `resolution` is `withdrawn`, `rebanned` or `superseded` |
| Alerts | Unchanged. `mitigation.withdrawn` fires when the withdrawal completes |
| Dashboard | Mitigation list and detail show the hold deadline and the deferring source next to expiry |

Every row in the table is a compatibility surface and gets reference
documentation, tests and a CHANGELOG entry. Detectors that parse the ingest
`status` must accept `unban_deferred`. The shipped
`scripts/prefixd-fastnetmon.sh` only logs `status` and branches on the HTTP
code and `mitigation_id`, so it needs no change. The metrics leave out a `source` label to keep their cardinality
bounded; the audit entry carries the source.

### 5. Configuration

- `timers.unban_hold_seconds`: global default, `0` (off). It must be at or
  below `timers.max_ttl_seconds`.
- `unban_hold_seconds` on a playbook: optional override of the global value
  for that playbook's mitigations, including `0` to turn the hold off. It must
  be at or below the playbook step's `ttl_seconds`; startup, reload and
  `PUT /v1/config/playbooks` refuse a larger value, naming the playbook.
- The hold is resolved at ban time and stored as `unban_hold_until`, so a
  playbook reload changes later bans only.

The hold is off by default. Whether a router samples before or after FlowSpec
is a platform fact prefixd cannot observe. On a platform that samples first,
a hold only delays the withdrawal of a false positive. The FastNetMon and
detector guides tell operators to enable it after a lab test shows blinding,
as M3AAWG recommends. Because the default is off, enabling the feature needs
no upgrade action.

`timers.quiet_period_after_withdraw_seconds` moves to the removed-keys table,
so a configuration that sets it fails to load with a message naming the key.
The `timers` object in `GET /v1/config/settings` loses that field and gains
`unban_hold_seconds`. Both changes need an upgrade note.

### 6. Detector interaction

prefixd does not need to know whether a detector dampens. The hold is a
minimum lifetime since the latest ban, so the effective delay is the longer of
the detector's wait and the hold, never their sum:

- FastNetMon sends its unban no sooner than `ban_time` after the ban and does
  not repeat a ban for a host it has already banned. With a hold at or below
  `ban_time`, its unban arrives after the hold and withdraws immediately. A
  longer hold applies only for the remaining time.
- A detector that resolves at once, such as Alertmanager, is held for the full
  hold.
- A ban during the hold extends the mitigation, resolves the deferral as
  `rebanned` and starts a new hold. No speaker call is made.

### 7. Durability, restart and the fence

- **Storage.** A new table `unban_deferrals` in PostgreSQL, added by a new
  numbered migration, holds `operation_id` (primary key), `mitigation_id`,
  `unban_event_id`, `pop`, `target_id`, `detector_source`, `actor_type`,
  `actor`, `reason`, `requested_at`, `hold_until`, `resolved_at` and
  `resolution`. A partial unique index allows one open deferral per
  mitigation. The migration also adds a nullable `mitigations.unban_hold_until`.
  Both are additive and need no row rewrite. Resolved rows are kept as
  history. No other datastore is involved.
- **Recording.** `begin_unban` writes deferrals for targets inside their hold
  and withdrawal requests for the rest, in the same transaction as the
  unban's replay record and under the same row locks. A resend of the same
  unban event ID that finds a deferral from that event answers
  `unban_deferred` and changes nothing. A replay after a re-ban resolved the
  deferral therefore cannot withdraw the later ban's extension.
- **Deadline.** The reconciliation `withdrawals` stage adds due open
  deferrals to its candidates. For each one it takes the lifecycle mutex,
  rereads the mitigation and the deferral, and checks that the speaker binding
  still matches `target_id`. It then persists the withdrawal request and
  resolves the deferral as `withdrawn` in one transaction, before any RPC.
  The delete uses `RetryPolicy::Durable`. A deferral completes within one
  `reconciliation_interval_seconds` after `hold_until`.
- **Timeout or ambiguous delete.** After the deadline the deferral is an
  ordinary immutable withdrawal request. A timed-out, failed or ambiguous
  delete leaves it pending for retry. It never becomes an announcement, and a
  fresh ban is refused while it is pending, as today.
- **No re-add after the deadline.** A mitigation with a due open deferral is
  excluded from announcement repair and leased re-add, as a pending
  withdrawal is. The `withdrawals` stage already runs before `announcements`
  in `reconcile()`, so a restart after a missed deadline withdraws before it
  repairs.
- **Restart and handover.** The deadline lives only in PostgreSQL. After a
  restart or fence handover, the active controller's first reconciliation
  pass completes every due deferral. A controller outage delays completion
  but cannot extend a mitigation: TTL expiry and the lease bound still apply.
- **Standby.** A standby records nothing and completes nothing. Ingest writes
  are refused with `503` by the fenced repository, and its reconciliation
  does no expiry work, as today.
- **Lifecycle mutex.** Unban selection and deferral, ban extension, operator
  withdrawal and deadline completion each hold the mutex and lock the
  mitigation row. Every outcome is therefore serialized: a ban, a withdrawal
  and a deadline can each find the deferral open, but only the first to
  commit resolves it.
- **Dry-run.** Holds apply in dry-run as in enforced mode, and the eventual
  withdrawal stays local, as every dry-run withdrawal does.

## Consequences

**Positive:**

- A blinded attack keeps its rule for at least the hold instead of one
  detection interval, with no extra speaker mutations.
- FastNetMon and other detectors that already wait are unaffected when the
  hold is at or below their wait.
- The hold never changes TTL, lease or withdrawal-intent guarantees.

**Negative:**

- A false positive from a fast-resolving detector stays installed for up to
  the hold unless an operator withdraws it.
- A sustained attack that the detector cannot see still flaps once per hold.
  Raising the hold, or a later backoff, is the remedy.
- The schema, ingest status, event outcomes, audit actions, metrics and
  configuration all change, and `quiet_period_after_withdraw_seconds` is
  refused.

## Test plan

Hold decisions take `now` as an argument, and tests set `unban_hold_until`
and `hold_until` directly. Interleavings use explicit ordering, never sleeps.

1. **Ban, unban, ban with a controlled clock.** With a 300-second hold:
   ban at `t`, unban at `t + 10` is deferred, ban at `t + 40` extends and
   resolves the deferral as `rebanned`, and the mock announcer records one
   add and no delete.
2. **Deferred and audited.** An unban inside the hold returns
   `unban_deferred`, records the event outcome, writes the `unban_deferred`
   audit entry, counts `prefixd_unbans_deferred_total`, and leaves the
   mitigation active with `deferred_unban` set. Reconciliation at
   `hold_until - 1s` does nothing; at `hold_until` it withdraws with the
   deferral's operation ID, actor and `detector_source`.
3. **Manual withdrawal inside the hold.** An operator withdrawal withdraws at
   once with the operator's actor, reason and a new operation ID, resolves the
   deferral as `superseded`, and a later reconciliation pass sends no second
   delete.
4. **Bounded by the TTL.** With a hold longer than the remaining TTL,
   `unban_hold_until` equals `expires_at`, `expires_at` never moves, and a hold
   above `max_ttl_seconds` or above the step TTL is refused at load, reload and
   playbook `PUT`.
5. **Negative control.** With the hold set to `0`, the same ban, unban, ban
   sequence produces three speaker mutations: add, delete, add. With the hold
   logic removed and the test kept, case 1 must fail.
6. **Restart, standby and ambiguity.** A due deferral is completed by a new
   controller after restart and is not re-added first. A standby leaves it
   open. A delete that times out at the deadline leaves a pending withdrawal
   request with the deferral's operation ID, and the rule is not re-announced.
7. **Replay.** A resend of the deferred unban's event ID answers
   `unban_deferred` and creates nothing; after a re-ban it still withdraws
   nothing.
8. **Every ingest path.** `/v1/events`, the batch route and every
   `/v1/signals/*` adapter that can unban defer the same way.

These are controller tests. Whether a router drops traffic before export is
router evidence and needs a dated receipt for each platform.

## Open questions

- Does IOS XR 7.7 with FlowSpec `local-install` drop matched traffic before
  NetFlow export on the line cards in use? The answer decides whether the
  pilot enables the hold and sets its length. It needs a lab capture of
  export records with a discard rule installed and removed.
- Should the hold also apply to detector blackholes? This design applies it
  to every detector mitigation of a playbook that sets it, because RTBH can
  blind sampling too, but no platform has been qualified.
