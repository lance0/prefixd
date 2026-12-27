# When does a leased rule disappear during an outage?

Run `just check-leases` from the repository root. `just check-formal` includes
it, and CI runs it in the `Formal (lease bounds)` matrix job on `main` and on
pull requests that change `formal/**`, `justfile`, `scripts/ci-docs-scope.py`
or `.github/workflows/ci.yml`. `just check-leases-deep` explores a longer clock
without the controls. Both use the [pinned TLC launcher](../tlc.sh) and the same
[requirements](../rule-ownership/README.md) as the ownership check. Set
`TMPDIR` for state files or `SHOW_TRACES=1` to print expected failures.

## Helper and old controller as two senders

The [helper model](Helper.tla) checks the lease rule of the guided upgrade.
`Lease` is 20 seconds, the minimum `lease_seconds` for leased upgrades,
`Answer` is 5 seconds, `Sample` is 2 seconds and `Read` is 5 seconds.
Both runs use a 22-second upgrade window, longer than either initial lease.
`Latest` is 22 plus `Lease`, so the watch cutoff is 17 seconds. Time runs to
`Horizon + Answer` so a late delivery can still be observed.

The helper starts a read every `Sample` seconds. A read samples the lease
at its start and answers after 0 to `Read` seconds; pending reads overlap.
A reply dispatches one repair only when no write is outstanding, the helper
is watching, the read started after the last repair reply (`fresh`) and the
request would extend the sampled lease. The watch condition is
`now + Lease + Answer < Latest`; a repair asks for
`Latest - now - Answer` only if at least `Lease`, reserving time for delivery and
reply. Delivery and reply stay within `Answer`, with the speaker counting
from delivery; delivery updates the deadline, reply sets `fresh`. The
controller renews at the start and at or just before the helper cutoff,
at most twice, arriving immediately or up to `Answer` later, so a late
renewal cuts near or after the cutoff and a second renewal lands there.
Both delivery orders are reachable.

`Floor` forbids a request below `Lease`; `NoShorten` forbids a helper
delivery that lowers the deadline at all, including from a stale read;
`LatestBound` forbids a helper delivery after `Latest`; and `Alive` requires
the lease to live through `Latest - Lease`. Without mutations the check
requires both delivery orders (`NoOrderCH`, `NoOrderHC`), a request above
the floor together with time past the cutoff and a live lease
(`NoLongCut`), and a second controller renewal arriving at or after the
cutoff and cutting the lease (`NoLateSecond`).

Changing `Lease` to 15 or 17 makes `Alive` fail; 20 passes. The 20-second
minimum leaves room for the worst repair chain: 5 seconds for a repair reply,
2 to the next sample, 5 for the read answer and 5 for the next delivery. The
17-second boundary fails `Alive`. When a fence is held, the implementation
gives its confirmation probe a separate 1-second budget before the next
renewal, so its worst chain is 5 + 2 + 5 + 1 + 5 = 18 seconds, still below the
20-second minimum with two seconds to spare. The helper model does not include
the fence probe.

Each helper decision has its own control: `floor` (a request one second
below `Lease`), `shorten` (dispatch without checking that the request
extends the sampled lease), `fresh` (accept a read started before the last
repair reply), `margin` (omit the `Answer` reserve) and `cutoff` (keep
watching past the cutoff). The first two fail `Floor` and `NoShorten`;
`fresh` fails `NoShorten`; `margin` fails `LatestBound`. `ReadCutoff`
catches a late sample even if the duration floor prevents a late send.

## Which deadline counts?

One rustbgpd injection lease covers the owner's leased FlowSpec and blackhole
routes. Let `L` be its duration and `M = max(L, reconciliation interval + L/3)`.
A keeper sends a renewal only if the **end** of the RPC budget, `now + L/3`,
fits within its local `renew_until + M`. With acceptance inside that budget,
the lease expires by `renew_until + M + L`. Allow RIB queue lag for removal.
See [ADR 003](../../docs/adr/003-fail-open-ttl.md) and the
[speaker reference](../../docs/reference/speaker-backends.md#injection-lease).

`Gone` checks the speaker against the latest deadline the owner's leased rows
had in storage, including the deadline before a deferral or withdrawal. The
model tracks that maximum at database visibility, independently of the
keeper's notifications. A short rule can last as long as a longer sibling.
`Published` checks each bound against deadlines evidenced by the initial
rows, successful snapshots and acknowledged writes across the keepers.
An empty runtime read uses the read time instead. In the withdrawal case
the inventory becomes empty only after the speaker delete.

### A longer lease at startup

In `upgrade`, the speaker starts with two lease periods and two steps left, long enough
to check `Ready` after a restart and shorter than the TTL of the rule. `Status` can
refresh that deadline or fail, even repeatedly. `Preserved` forbids shortening
before `Ready`. `Normal` allows one RPC budget and the next clock boundary to
return to the configured duration, so the renewal after `Ready` must succeed.
`Continuous` requires a live rule through its TTL while renewals succeed.
This case has one controller, no standby, no database outage, no lost renewal
and no slow status answer. After the TTL of the rule the cutoff also stops the
renewal that would shorten the lease, so a longer one then runs to its own end or
until reconciliation removes the rule
([ADR 051](../../docs/adr/051-guided-compose-upgrade.md)).
Crashes and restarts can interleave with delivery, but time advances only
with a running keeper that had a renewal opportunity. This does not cover
downtime, another writer changing the deadline unseen, or a stalled speaker.
`NoReadyRestart` requires a trace through two restarts and early readiness.

### Two deadlines across takeover

In `batch`, both keepers start with deadlines 9 and 11. One transaction
moves them to 14 and 16 (add four to each number in the deep run).
`ExtensionLands` makes both visible together. `BatchBound` requires the
writing keeper to cover the longer deadline after acknowledgement,
including when an older snapshot publishes afterward. The check uses
the maximum at database visibility, independent of the notification.

`NoBatchHandoff` requires a takeover between visibility and acknowledgement.
`NoLostBatch` requires the same ordering with a lost reply: the former
writer still knows 11, the new controller reads 16 and renews the lease.
`NoOverlap` requires a stale read across the write. `NoFormer` requires
the former controller to renew after losing the fence. Only the intent
write needs the fence.

### Why the hold deadline is too early

The [ADR 036 limits](../../docs/adr/036-unban-hold.md#5-bounds) must both
produce counterexamples to expiry by `hold + M + L`:

- `StandbyLimit`: a standby adopts the original deadline. The active process
  commits a shorter hold. Database access fails before the standby learns of
  it. Only the standby sends renewals in this case.
- `LateLimit`: the active process assumes a timed-out COMMIT succeeded and
  lowers its bound. A new read still sees the old row and publishes it. The
  COMMIT then lands and the database becomes unavailable.

In either case a successful inventory publication that sees the deferral
restores the shorter bound (`Fresh`). If it arrives by the hold deadline,
`Restored` also checks speaker expiry by the stricter limit. A later read
cannot take back time already granted. `NoRecovery` must fail in both cases,
including after the old read in the late-COMMIT case.

## Steps and code

The [model](Leases.tla) starts with one installed rule and a live lease.
The [settings](Leases.cfg) select the outage case by default. The
[runner](check.sh) checks separate families of interleavings.

| Actions | Counterpart |
| --- | --- |
| `Read`, `Publish`, `ReadFails` | [Reconciler](../../src/scheduler/reconcile.rs) `observe_leased_intent`, [repository](../../src/db/repository.rs) `active_mitigation_inventory`, [keeper](../../src/domain/lease.rs) `intent_generation`, `observe_intent_expiry_if` and `publish_read`. One outstanding snapshot per process. A local lowering invalidates a pending read. |
| `Extend`, `ExtensionLands`, `Acknowledge`, `LoseReply`, `Rollback` | `extend_mitigation_for_event`, `observe_leased_write`. The transaction may become visible before or after a lost reply. A successful write protects its deadline through the next publication. |
| `Defer`, `DeferralLands`, `Lower`, `Rollback` | `begin_unban_plan`, [commit_unban_plan](../../src/api/handlers.rs), `observe_deferred_expiry`. A timeout after dispatch lowers the local bound even if the transaction later aborts. |
| `Withdraw`, `Delete`, `Finish` | `begin_withdrawal`, `complete_withdrawal`, `finish_withdrawal`. A pending request alone does not remove a route. |
| `Outage`, `Reconnect` | Loss and return of database access around inventory reads. An outstanding snapshot or COMMIT can still finish. |
| `LoseFence`, `Takeover` | [Fence](../../src/fence.rs) `maintain`, `try_acquire`. Both processes can renew, including the previous holder ([ADR 042](../../docs/adr/042-controller-fence.md)). |
| `Crash`, `Adopt`, `SeedRead`, `Start` | Process loss, [keeper](../../src/domain/lease.rs) `recover`, `start_lease_renewals_from_rows` and `seed_from_active_rows`, and [startup validation](../../src/guardrails/blackhole.rs) `check_lease_startup_snapshot` (called from [src/main.rs](../../src/main.rs)). An RPC can outlive the process. |
| `Try`, `Deliver`, `Drop`, `Tick` | `run_lease_renewals`, `renew_once`, `stopped_at_bound`, unfenced `renew_lease` and speaker time. A request can land now or one tick later, or fail. |
| `Status`, `Ready` | `confirm_lapse` before the first ready record, then `ready_recorded` from the [fence](../../src/fence.rs), which wakes `run_lease_renewals`. |
| `SpeakerRestart`, `Repair` | Incarnation change observed by `probe_restart`, then successful `sync_announcements_with` or `sync_blackholes_with` and `observe_add_at`. |

## Deciding functions, rule provenance and assumptions

Fourteen Rust functions decide the rules checked by this model:

- [src/domain/lease.rs](../../src/domain/lease.rs): `LeaseKeeper::stopped_at_bound`, `LeaseKeeper::renew_once`, `LeaseKeeper::publish_read`, `LeaseKeeper::observe_intent_expiry_if`, `LeaseKeeper::observe_leased_write`, `LeaseKeeper::observe_deferred_expiry`, `LeaseKeeper::seed_from_active_rows`, `LeaseKeeper::recover`, `LeaseKeeper::probe_restart`, `LeaseKeeper::observe_add_at`
- [src/scheduler/reconcile.rs](../../src/scheduler/reconcile.rs): `ReconciliationLoop::observe_leased_intent`
- [src/api/handlers.rs](../../src/api/handlers.rs): `commit_unban_plan`
- [src/scheduler/renewal.rs](../../src/scheduler/renewal.rs): `publish`
- [src/fence.rs](../../src/fence.rs): `FencedAnnouncer::renew_lease`

Rule provenance by ADR section:

- `Gone`, `OutageBound`, `LoopBound`, `StartupStop`, `Published`, `BatchBound`, `Continuous`: [ADR 003 — Amendment: the lease is bounded by leased TTLs](../../docs/adr/003-fail-open-ttl.md#amendment-the-lease-is-bounded-by-leased-ttls) and [Amendment: the renewal bound comes from stored state](../../docs/adr/003-fail-open-ttl.md#amendment-the-renewal-bound-comes-from-stored-state)
- `CurrentPair`, `NoRevival`: [ADR 027 — Owner and lease](../../docs/adr/027-blackhole-mitigations.md#owner-and-lease) and [Amendment: leased FlowSpec](../../docs/adr/027-blackhole-mitigations.md#amendment-leased-flowspec)
- `Fresh`, `Local`, `Restored`, `StandbyLimit`, `LateLimit`: [ADR 036 — §5 Bounds](../../docs/adr/036-unban-hold.md#5-bounds)
- Unfenced renewal across standby and handoff (`NoFormer`, `NoTakeover`, `NoBatchHandoff`, `NoLostBatch`): [ADR 042 — Standby and lease renewal](../../docs/adr/042-controller-fence.md#standby-and-lease-renewal)

Assumptions about other systems:

- **PostgreSQL:** `active_mitigation_inventory` reads one MVCC snapshot; multi-row renewal batches commit atomically; the session advisory lock serializes intent writers on one database; a timed-out COMMIT either commits atomically or rolls back.
- **rustbgpd:** One owner-wide lease timer covers all leased routes of that owner; `RenewLease` rejects a mismatched `(incarnation, sequence)` generation or an expired lease and never resurrects dropped routes; daemon restart creates a new incarnation and drops prior leased routes; an accepted `RenewLease` takes effect within the client's `L/3` RPC budget.
- **Clock and scheduler:** Monotonic clocks advance at a bounded, uniform rate with no clock skew modeled; a renewal RPC does not land after its `L/3` budget expires.

## Controls and witnesses

Each switch changes one decision. TLC must exit with an invariant failure
and name the requested invariant. The runner also requires a successor for
each action across passing runs. Helper switches use four workers because
their counterexamples are otherwise slower to reach; the result and named
invariant are unchanged.

| Change | Required failure |
| --- | --- |
| Remove the cutoff during database loss (before 0.28.0) | `OutageBound` |
| Reset the bound to startup time on every restart | `LoopBound` after at least two starts |
| Give an overdue startup row the runtime margin | `StartupStop` |
| Ignore the RPC budget when testing the cutoff | `Gone` |
| Raise on an unknown extension or refresh on a failed read | `Published` for each |
| Publish the shorter row of an acknowledged batch or drop its watermark on an old read | `BatchBound` for each |
| Forget a write across a stale read or ignore a longer sibling when lowering | `Continuous` for each |
| Publish a locally invalidated snapshot | `Local` |
| Keep the old maximum on a fresh standby read | `Fresh`, `Restored` |
| Shorten a longer lease before ready, or take a failed status read as nothing left | `Preserved` for each |
| Take a failed status read as plenty left | `Continuous` |
| Keep the longer lease after ready, or do not wake the renewal at ready | `Normal` for each |
| Accept another incarnation or renew an expired generation | `CurrentPair`, `NoRevival` |
| Change the helper lease from 20 to 15 or 17 seconds | `Alive` |
| Request one second below the helper floor, or dispatch without extending | `Floor`, `NoShorten` |
| Let a read started before the last repair reply dispatch a repair | `NoShorten` |
| Omit the helper's reply reserve | `LatestBound` |
| Keep watching past the cutoff | `ReadCutoff` |

Without mutations, TLC must also find a renewal, a read overlapping a write,
a takeover with renewal, renewal by a former holder, survival through a short
outage, lapse after hitting the cutoff in a long outage, repeated starts and
repair after speaker restart. The `No…` witness invariants deny those histories.

## Bounds and measurements

One tick is `L/3`, `L = 3`, hold deadline 2. Normal and deep runs use original
deadlines 9 and 13, intervals 2 and 4, margins 3 and 5, and horizons 23 and 29.
An extension adds 7 to the original deadline. A sibling lasts 2 ticks longer
than the original. New extensions, withdrawals, speaker restarts and fence loss
start through tick 1 or 4; reads and outages through tick 3 or 6. Completion
can come later. Restart loops can continue while the lease lives.

Before the batch case, 2026-12-23, OpenJDK 21, TLC 1.7.4, four workers for passing runs, one for
expected failures. Distinct states per passing run; totals sum separate graphs.

| Case | Normal | Deep |
| --- | ---: | ---: |
| Healthy extension | 1,307 | 1,832 |
| Shared lease and hold | 641 | 851 |
| Outage and recovery | 2,240 | 3,428 |
| Extension and lost reply | 13,482 | 18,726 |
| Withdrawal | 9,460 | 16,286 |
| Speaker restart | 1,477 | 2,148 |
| Controller restart loop | 2,746 | 3,948 |
| Late commit | 18,270 | 26,274 |
| Standby | 10,248 | 14,760 |
| Two controllers and handoff | 932,858 | 1,470,847 |
| Total | 992,729 | 1,559,100 |
| Recipe wall time | 56 s | 40 s |

That normal recipe included 12 guard switches, both documented limits and the
witnesses. Both recipes reached all 28 actions. The helper check runs after
those cases. It requires all seven helper actions, the 15- and 17-second
survival counterexamples, and a separate counterexample for each of five
decisions.

With the batch case, 2026-12-23, OpenJDK 21.0.13.1 and the same TLC settings.
The extension case now distinguishes a lost reply from an acknowledgement.
The other nine existing cases kept their state counts. Both runs reached
all 28 actions. The normal run caught all 13 guard switches.

| Case | Normal | Deep |
| --- | ---: | ---: |
| Extension and lost reply | 14,910 | 20,610 |
| Two-row batch and takeover | 95,566 (1 s) | 129,838 (1 s) |
| Total | 1,089,723 | 1,690,822 |
| Recipe wall time | 54 s | 35 s |

`Continuous` assumes a running controller with a timely attempt each tick,
a reachable speaker, and a write and its notification within the same tick.
It checks uninterrupted presence through live intent in the healthy and shared
cases. No continuity claim covers a crash, unknown commit or speaker restart.

These are bounded safety checks, not a proof of Rust, PostgreSQL or rustbgpd.
Each case has one transaction at most. Only `batch` changes two rows.
It explores the transaction, reads and handoff within tick zero, then
runs both keepers to the cutoff without further reads. The `handoff` case
allows a slower takeover; `extension` allows a slower write and lost reply.
The model does not combine every fault, model SQL locks, delayed adds or
deletes, lease-duration changes, empty startup inventories, clock skew, the
fence confirmation probe, or RPC acceptance beyond the assumed budget. The
helper model samples four delivery/reply splits within `Answer` and three
controller send times (start, cutoff - 1, cutoff); intermediate delays lie
between these bounds.
It does not establish
scheduler fairness, router enforcement or cleanup of unleased routes. The
[ownership model](../rule-ownership/README.md) covers late route operations.
