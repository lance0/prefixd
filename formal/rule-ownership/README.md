# Who owns a rule at the speaker?

Run `just check-rule-ownership` or `just check-formal` from the repository root.
CI runs it in the `Formal (rule ownership)` matrix job on `main` and on pull
requests that change `formal/**`, `justfile`, `scripts/ci-docs-scope.py` or
`.github/workflows/ci.yml`. It needs Bash, GNU coreutils, `just` and a
JDK (tested with OpenJDK 21). [The launcher](../tlc.sh) uses curl on the first
run and checks the SHA-256 of TLA+ tools 1.7.4 on every run. For offline use,
set `TLA2TOOLS_JAR` to a copy of that jar.

TLC starts empty or with a retained legacy rule. It tries every ordering of the
steps in [the model](Ownership.tla), remembering states it has already seen.
A safety failure gives a sequence of steps that ends in a bad state. A progress
failure shows how the system can stay wrong forever. Set `SHOW_TRACES=1` to
print the expected failures too. [The runner](check.sh) varies the
[base settings](Ownership.cfg) and checks both TLC's exit code and the named
failure. A timeout, syntax error or a switch that stops reproducing its bug
fails the recipe. The coverage check requires a successor for every action
across the successful runs, even when another path found that state first.

## Two limits of ordinary calls

The controller fence stops a stale turn from **starting** another call. It
cannot stop a request already sent. Run with both exceptions disabled and
ordinary calls fail these checks, even with one controller:

- **`LateAdd` (`AllowLateAdd`).** An add times out. A delete finds nothing
  and the withdrawal completes. The add arrives. `NoReturn` fails. The model
  tags the row written by that outstanding add, not every unknown route.
  A matching blackhole is cleaned up. Ordinary FlowSpec only warns about a
  [possible late add](../../docs/reference/speaker-backends.md#interactive-speaker-deadline).
  A shared lease can keep it alive. `StrictConvergence` exposes that permanent
  difference even after the inputs stop.
- **`LateDelete` (`AllowLateDelete`).** One delete stalls before reaching the
  speaker. A retry succeeds. A second admission reuses the key and injection
  owner. The first delete lands and removes the replacement. `KeepsReplacement`
  fails for both route kinds. `AfterRepair` also requires a trace where the
  replacement was installed, went missing and was restored before that delete.
  The database still wants the replacement. The next successful repair puts it
  back. There is **no** exception for a missing active rule at convergence.

Neither exception excuses sending a fresh call from a lost turn. The model
checks `Converges` with both kinds of delayed call in play together. Once both
are spent and recovery finishes, only the tagged, unowned FlowSpec add can
remain outside the active set.

### Would guarded calls help?

These are experiments, not a claim that ordinary routes use the
[guarded scrubber interface](../../src/bgp/guarded.rs).

- `delete only` isolates the delete race by disabling delayed adds. Comparing
  the admission revision at the speaker prevents the old delete from removing
  a new admission, including after repair.
- `window` lets an add use an outstanding window. Even with revision checks,
  an empty key has no newer row to compare against. `NoReturn` still fails.
- `barrier` drains or invalidates the outstanding add window **before** the
  final revision-checked delete. Both exceptions are off, both call types can
  be delayed, and both route kinds converge exactly. This assumes the
  [pending-mutation barrier](../../docs/project/scrubber-diversion-contract.md#finalize-withdrawal-behind-a-pending-mutation-barrier)
  survives restart. A client timeout is not that barrier.
- [ADR 048](../../docs/adr/048-guarded-rule-calls.md) (`number`) projects
  the ordering onto one key for the progress check. `FenceAdd` marks a
  delayed add stale when a delete covers its admission, including on absence.
  An older delete cannot remove a newer admission or fence its add.
  Two more starting states represent cutover after the speaker blocks legacy
  writers. `Adopt` stamps a live exact match in one commit. A withdrawal can
  instead delete that exact legacy row without first adding it. A same-owner
  payload conflict stays untouched until `Leave` models outside resolution.
  The model assumes legacy calls are blocked and abstracts adoption at commit;
  it does not simulate the old writer or lease handoff.

### Ordering check

[Numbers.tla](Numbers.tla) checks safety separately for the shared commit
algorithm. Two controllers alternate authority arbitrarily. Each can hold
one authorized call across takeover. TLC explores four calls, two admissions,
one daemon restart and one allocator rollback in any order. `Authorize`
combines allocation with the final check: a lost turn before the check can
waste a number but cannot send. The fault switches split those steps.
`Land` may leave a duplicate delete in flight after a successful retry.
A second key contributes deletes to the same floor. By symmetry the main
key's add can be the unrelated add. Repairs use the same frozen content.

`Restart` clears the RIB and floor but leaves calls in flight. `Restore`
keeps validated intent, resets the allocator above visible state and requires
no outstanding calls. This models a proven drain, not a timeout. The
`undrained` control permits delivery after rollback, with gaps in the old
sequence. ADR 048 avoids this rollback by taking numbers from the database
clock; the runs without `Restore` cover that case, because numbers then never
fall. `Restore` stands for a clock that went back as well. Neither check reconstructs lost business intent, models PostgreSQL
replication or proves an unbounded protocol. The progress check below does
not model allocator rollback or repeated cross-key starvation.

| Fault | Required counterexample |
|---|---|
| `no incarnation` | `NoReturn`: a previous process's add lands after restart. |
| `late add` | `NoReturn`: a checked add takes its number after withdrawal. |
| `early delete` | `CanWithdraw`: a repair outranks the reserved delete. |
| `fall` | `FloorMonotone`: an older delete lowers the floor. |
| `overwrite` | `RowMonotone`: an older add replaces a higher stamp. |
| `no reseed` | `CanWithdraw`: a restored counter cannot delete a retained row. |
| `skip absent` | `NoReturn`: an absent delete leaves an outstanding add valid. |
| `undrained` | `NoReturn` and `KeepsReplacement`: unseen calls outrank post-restore decisions. |
| `late delete` | `KeepsReplacement`: an old authorized delete takes a fresh number after reuse. |

## Steps and their counterparts

| Step | What it represents |
|---|---|
| `Create`, `Refuse` | [`persist_new_mitigation`](../../src/api/handlers.rs): persist before dispatch; a definite injection-owner refusal retires a new row locally. An unknown insert commit may have stored the row or nothing. |
| `Extend`, `Tick`, `CancelExpired` | [`extend_flowspec_lifetime`](../../src/domain/lifetime.rs), [`extend_mitigation_for_event`](../../src/db/repository.rs), clock advance, and [`AddAuth::ensure`](../../src/bgp/announcer.rs) just before dispatch. |
| `Withdraw`, `Expire` | [`request_withdrawal_at`](../../src/domain/withdrawal.rs) and [`expire_candidates`](../../src/scheduler/reconcile.rs) freeze the rule, actor, reason and operation before deletion. |
| `SelectDelete`, `LostReply`, `Finish` | [`complete_withdrawal`](../../src/api/handlers.rs) calls [`finish_withdrawal_request`](../../src/domain/withdrawal.rs) and `complete_request`. A lost delete reply or failed final commit leaves the original request pending. A final commit that landed despite a lost reply has the same durable state as `Finish`. |
| `Add`, `DelayAdd`, `LandAdd` | [`mutation_call`, `add_leased_flowspec`, `add_leased_blackhole`](../../src/bgp/rustbgpd.rs): immediate effect, timeout with a request outstanding, or later effect. |
| `Delete`, `DelayDelete`, `LandDelete` | [`delete_flowspec`, `delete_blackhole`](../../src/bgp/rustbgpd.rs), including a successful retry while the earlier request is outstanding. Absence is an idempotent answer. |
| `Repair`, `BadRead` | [`sync_announcements_with`, `sync_blackholes_with`](../../src/scheduler/reconcile.rs) select repairs only from complete reads. A failed or partial read cannot initiate a repair or cleanup. An independent pending withdrawal can proceed. |
| `StartWalk`, `Inventory`, `Orphan` | [`sync_blackholes_with`](../../src/scheduler/reconcile.rs) reads the ledger and speaker separately. `withdraw_orphan` checks current ownership and [`read_blackhole_bounded`](../../src/bgp/announcer.rs) under the lifecycle lock. [`report_late_adds`](../../src/scheduler/reconcile/late_add.rs) does not delete FlowSpec. |
| `Lose`, `Acquire`, `Resume`, `Restart` | [`ControllerFence::set`, `try_acquire`, `Turn::ensure`](../../src/fence.rs). Loss invalidates a saved decision even if the same process regains the lock. Restart drops local work, not durable state or sent calls. |
| `WindowEnds` | Expiry or invalidation of the authority from [`issue_window`](../../src/bgp/guarded.rs) before `delete_guarded` (implemented in [src/bgp/rustbgpd_guarded.rs](../../src/bgp/rustbgpd_guarded.rs)). |
| `OtherWriter`, `Leave`, `SpeakerLoss` | External events: another injection owner takes or vacates the key, or the speaker loses a local route. |
| `StopInputs` | The environment stops changing. This is a modeling assumption, not a controller action. |

## Deciding functions, rule provenance and assumptions

Fifteen Rust functions decide the rules checked by this model:

- [src/fence.rs](../../src/fence.rs): `ControllerFence::set`, `Turn::ensure_for`, `FencedAnnouncer::announce_leased`
- [src/bgp/announcer.rs](../../src/bgp/announcer.rs): `AddAuth::ensure`, `Attempts::send`
- [src/bgp/rustbgpd.rs](../../src/bgp/rustbgpd.rs): `RustBgpdAnnouncer::mutation_call`, `RustBgpdAnnouncer::delete_flowspec`, `RustBgpdAnnouncer::delete_blackhole`
- [src/api/handlers.rs](../../src/api/handlers.rs): `persist_new_mitigation`
- [src/domain/withdrawal.rs](../../src/domain/withdrawal.rs): `validate_withdrawal_owner`, `complete_request`
- [src/scheduler/reconcile.rs](../../src/scheduler/reconcile.rs): `ReconciliationLoop::sync_announcements_with`, `ReconciliationLoop::sync_blackholes_with`, `ReconciliationLoop::withdraw_orphan`
- [src/scheduler/reconcile/late_add.rs](../../src/scheduler/reconcile/late_add.rs): `ReconciliationLoop::report_late_adds`

Rule provenance by ADR section:

- `KeepsForeign`, `CompleteRead`, `OneCleanup`, `RetiresRefusal`, `Converges`: [ADR 027 — §4 Speaker contract](../../docs/adr/027-blackhole-mitigations.md#4-speaker-contract), [§5 Reconciliation and ownership](../../docs/adr/027-blackhole-mitigations.md#5-reconciliation-and-ownership), and [Amendment: leased FlowSpec](../../docs/adr/027-blackhole-mitigations.md#amendment-leased-flowspec)
- `NoReturn`, `KeepsReplacement`, `FreshAdd`, `KeepsRequest`, `AfterRepair`, `StrictConvergence`: [ADR 042 — Tenure, epoch, and turns](../../docs/adr/042-controller-fence.md#tenure-epoch-and-turns) and [Loss and one in-flight RPC](../../docs/adr/042-controller-fence.md#loss-and-one-in-flight-rpc)
- Revision-guarded deletion and window barrier experiments (`delete only`, `window`, `barrier`): [ADR 030 — §4 Isolate lease owners and preserve failure intent](../../docs/adr/030-scrubber-diversion.md#4-isolate-lease-owners-and-preserve-failure-intent)
- `ExactAdoption`, `FloorMonotone`, `RowMonotone`, `CanWithdraw`, `Reseeded` (`Guard = "number"` and `Numbers.tla`): [ADR 048 — Decision](../../docs/adr/048-guarded-rule-calls.md#decision), [Request to rustbgpd](../../docs/adr/048-guarded-rule-calls.md#request-to-rustbgpd), [Controller ordering](../../docs/adr/048-guarded-rule-calls.md#controller-ordering), and [Restore and failover](../../docs/adr/048-guarded-rule-calls.md#restore-and-failover)

Assumptions about other systems:

- **PostgreSQL:** Session advisory locks exclude concurrent writers on one database (direct or session-mode connection); `withdrawal_requests` enforces at most one pending deletion per mitigation; committed intent and terminal history survive controller restarts with microsecond `timestamptz` precision.
- **rustbgpd:** Enforces `injection_owner` exclusivity per key (`FAILED_PRECONDITION` on foreign-owner add or delete without `override_owner`); `allow_missing: true` returns `NOT_PRESENT` for an absent route; list reads return a complete local RIB snapshot or an error; daemon restart creates a new incarnation and drops local leased state; for the ADR 048 `number` mode, rustbgpd maintains the per-owner delete floor and per-row commit numbers in memory and blocks legacy writers after cutover.
- **Environment:** One database per POP/speaker target (no second controller on another database with the same owner); inputs eventually stop (`StopInputs`) with reachable database and speaker for liveness (`Converges`); BGP export and router FIB enforcement are outside the model.

## Regression checks

| Switch | Required failure |
|---|---|
| `restore` | `NoReturn`: a blackhole repair resumes after another controller withdrew the rule and the first regained the fence. |
| `reuse` | `KeepsReplacement`: the old controller dispatches a stale delete after the other controller finished withdrawal and admitted a replacement. |
| `expired` | `FreshAdd`: a repair resumes past the deadline without rechecking the turn and clock. |
| `no reread` | `OneCleanup`: a blackhole listed during a walk was already withdrawn before cleanup took the lock. A second delete would also produce a false audit entry. |
| `precision` | `RetiresRefusal`: comparing nanoseconds against a microsecond timestamp leaves a refused admission active. |
| `ignore owner`, `rewrite` | `KeepsForeign`, `KeepsRequest`: delete another writer's rule, or replace the original withdrawal on retry. |
| `failed`, `partial`, `blind cleanup` | `CompleteRead`: act on an unsuccessful inventory. |
| `no repair` | `Converges`: disable recovery specifically after a delayed delete undid a repair. |
| `ignore payload` | `ExactAdoption`: stamp a same-owner legacy rule with different attributes. |

The first three controls correspond to `9582c2a4`, the next two to `98d7da63`
and `9381b351`. The controls for stale turns leave both late-call exceptions
on so that a different, already dispatched call cannot satisfy the test.

## Bounds and progress

One POP, one database, one leased rustbgpd key, one or two controllers, two
successive admissions. The numbers on routes identify which admission wrote
them. Ordinary calls see the same owner, not those numbers. The other writer
has a distinct owner enforced at the speaker. One local job holds the lifecycle
lock, one interrupted decision can survive a takeover, and at most one add and
one delete can be outstanding together. The clock counts zero, one or two ticks
remaining. Expiry stops new adds; it does not mean an instantaneous delete.
`NoReturn` checks completed withdrawal or expiry and superseded admissions.

Weak fairness means a step that stays possible cannot be postponed forever.
`StopInputs` eventually ends changes, faults and new delays. `Work` must then
make progress. The remaining steps drain calls, release any foreign row,
restore a stable holder, finish withdrawals and repair missing rules. No
endless retry failures, permanent contention or further clock advances are
assumed in that suffix. There is no wall-clock bound.

The model assumes the same frozen route attributes, enough terminal history
for a blackhole match, complete successful recovery reads and working storage.
It does not model ambiguous blackhole matches, unleased writes, lease renewal,
GoBGP, other keys or POPs, policy changes, every database statement, BGP
export or router enforcement. It checks a design, not the Rust implementation.

### Measured run

2026-12-22, OpenJDK 21, four TLC workers and a 4 GiB heap limit. The recipe
took 78 seconds including 20 expected failures. All 30 actions ran. Times
below are TLC's elapsed seconds for each successful run, not service latency.

| Calls | Controllers | FlowSpec distinct states | Seconds | Blackhole distinct states | Seconds |
|---|---:|---:|---:|---:|---:|
| Ordinary | 1 | 16,622 | 1 | 36,126 | 2 |
| Ordinary | 2 | 168,186 | 9 | 282,110 | 16 |
| Revision, delayed deletes only | 2 | 33,696 | 3 | 51,680 | 2 |
| Revision and add barrier | 2 | 52,770 | 3 | 81,026 | 3 |
