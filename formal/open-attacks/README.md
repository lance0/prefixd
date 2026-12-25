# How long does an attack keep its rule?

Run `just check-open-attacks` from the repository root; `just check-formal`
includes it, and CI runs it in the `Formal (open attacks)` matrix job on `main`
and on pull requests that change `formal/**`, `justfile`,
`scripts/ci-docs-scope.py` or `.github/workflows/ci.yml`. It needs
what the [first model](../rule-ownership/README.md) needs and uses the same
[launcher](../tlc.sh), with TLA+ tools 1.7.4 checked by SHA-256.
`just check-open-attacks-deep` checks larger bounds and is not a CI job. It
writes its states under `TMPDIR`. `JOBS` sets how many controls run at once (4),
and `SHOW_TRACES=1` prints the trace of each expected failure.

[The model](OpenAttacks.tla) checks the design of
[ADR 045](../../docs/adr/045-open-attacks.md), sections 3 to 6, including
renewal. It does not prove the code. [The runner](check.sh) varies the
[base settings](OpenAttacks.cfg). The design must satisfy every property. Then
each guard is removed once, and the named property must fail. The runner also
fails if an action is never reached, if a guard has no control, or if a control
ends in a timeout, a parse error or another failure.

## What the model found

These rules in the ADR come from this model or its review, and its results rest on
them. The switch in parentheses removes one.

1. **An end counts as soon as it is committed (`added end`, `paired end`).** A
   resolve arrives before its ban, and its COMMIT is slow. The ban arrives, creates
   its rule and opens. Then the resolve commits. It saw no ban, so it ended nothing,
   and a resend is only a replay. A check that sees only the ends that a decision
   added renews the rule up to the maximum age. Every check therefore uses the same
   effective end: a row that a decision added for the event, a stored unban with the
   same source, ID and POP, or the policy (mode, setting and maximum age). An added row
   is permanent, and the event itself never changes. The two can then commit in either
   order (`SeeEndLast`, `SeeBanLast`), and a ban waits for no lock of an unban.
2. **Every end also ends a stored ban without an answer (`unknown end`,
   section 3).** Without this rule, a ban stores its event. A safelist entry from
   another POP is added and removed. The ban goes on, opens, and is renewed. The
   same happens to a ban that fails without a rule, when its setting is turned off
   and on before the detector sends it again.
3. **A replay answers from the three stored sets alone (`replay sets`,
   section 6).** `SameAnswer` compares them with the first decision, which the
   model keeps apart from the row. The replay of
   [ADR 036](../../docs/adr/036-unban-hold.md#4-repeats-and-replays) reads the
   present rule: an unban first answers `unban_deferred`, and its replay answers
   `withdrawn` once the rule has ended or a new ban has reclaimed it.
4. **An unban reads its rules again when it has all locks (`read again`, section
   6).** A ban links a new rule, its COMMIT is slow, and its caller gives up. The
   unban reads no rule. The COMMIT lands before the unban has all its locks. An unban
   that decides on its first set ends the attack and leaves the rule. Rules
   are locked in the order of their IDs, so the unban starts over when the set grew.
5. **A renewal is judged when it decides (`rule lock`, section 5).** Its COMMIT can
   land later and then writes that decision (`LandsAsDecided`), even after the old
   deadline, if expiry did not have the row first. `SeeLateRenewal` shows this, and
   `RulesEnd` that the rule still ends. The rule stays locked until then. Expiry
   compares `updated_at`, so a renewal must write it.
6. **Turning off a source is not a stored end (`stored end`).** A creates a
   rule, B extends it, then B's source turns off. A's exact end finds the rule
   through A's links, outside the usual selection. B no longer renews it, but
   keeps its TTL. Only a stored end for B lets A cut that TTL short. An added
   row or a paired unban counts, including one in the current decision.
7. **Choose one report for the step (`latest stop`, `shortest ttl`, `event
   order`).** Choose the latest receipt plus the action's age, then the
   shortest TTL among ties, then the lowest event UUID. Use that TTL for both
   the half-step check and the new deadline. Apply the lifetime cap to the
   result. `RightHolder` checks the choice even when the deadlines agree.

### Limits that no guard removes

The runner requires a trace for each, so this list cannot go stale unnoticed.

- **`StopStays`.** The stop can move back. A and B hold a rule, a renewal uses the
  later stop of B, and B ends. The deadline stays, so the rule can outlive the
  stop of A, by less than one TTL. It never outlives the latest stop that any of
  its attacks gave it (`EndsByStop`).
- **`EndStopsLate`.** The COMMIT of a renewal is sent, then an end is committed, then
  the renewal lands. No end waits for a renewal. The deadline is at most one TTL after
  the decision of the renewal (`RightDeadline`, `LandsAsDecided`), so at most one TTL
  after the end. Every later renewal sees the end (`NotAfterEnd`). An unban that
  selects the rule waits for its lock. The end is therefore one that does not touch the
  rule: here the unban of a source that holds the rule of another, or a safelist entry.
  A reload, a playbook save, an inventory change, turning the setting off or a local
  safelist entry can also land after that COMMIT, so the rule keeps at most one old
  TTL; a pause waits for the renewal.
- **`UnbanFindsAll`.** The COMMIT that creates the rule of a ban is still in flight when
  the unban of that ban decides. The rule appears afterward and ends at its deadline.
  Its attack has ended, so it is never renewed.
- **`EntryEndsStored`, `EntryEndsAll`.** A safelist entry from another POP ends the
  attacks that its statement can see. A ban whose event is stored after that
  statement started is missed, also if its event commits before the entry. The attack
  opens. No rule is renewed while the entry exists. If the entry is removed before
  the deadline, renewal goes on.
- **`OffEndsAll`.** The insert of a ban can still be in flight while its setting is
  turned off and on again. The row lands later, a retry recovers the ban, and it
  opens. It is then renewed.
- **`WithdrawalsEndAll`.** An attack has two rules. The COMMIT of one withdrawal is
  slow, and a second one withdraws the other rule. Each saw one live rule left, so
  neither ends the attack. It stays shown as open without a rule, and nothing is
  renewed.

## Properties

| Requirement | Property |
|---|---|
| No renewal after the attacks ended | `NotAfterEnd`: at the decision, an attack that lists the rule is open and no decision has ended it |
| No renewal past the stop or the deadline, or while paused, deferred or withdrawing | `NotPastStop`, `WithinLifetime`, `NotPastDeadline`, `NotPaused`, `NotDeferred`, `NotWithdrawing` |
| No renewal while safelisted, with the setting off, for a changed customer or playbook, or of a blackhole or a person's rule | `NotSafelisted`, `NotOff`, `NotChanged`, `NotManual` |
| A renewal writes the smallest of three deadlines: one selected TTL from now, the stop, the lifetime | `RightDeadline` uses an independent comparison of the two reports. `RightHolder` checks the chosen ID in runs with `Witness` on |
| An unban ends its own ban and, if its source names only the victim, the other ban of the same source. It changes no other attack, also when it lands late | `UnbanEndsIts`. It works out this set from the layout, not from the selection of the action |
| No unban shortens or withdraws a rule that another open or `unknown` attack lists | `UnbanSpares` |
| An unban leaves no renewable rule of its source behind when no other attack lists it | `NoneLeft` |
| Only the process with the turn renews | `NotWithoutTurn` |
| A renewal whose COMMIT lands late writes what it decided, on a live rule, at most one TTL after the decision. An attack that held the rule can have ended meanwhile | `LandsAsDecided` |
| Expiry cannot withdraw a rule whose deadline moved into the future while it waited | `FreshExpiry` checks the deadline at the withdrawal, without consulting the saved version |
| An ended attack never becomes open again | `NeverReopens` |
| A replayed unban gives the same answer | `SameAnswer` for the three sets of rule IDs, `ReplayIdle` for no change of a rule, an attack or the record. The model has no status; the ADR takes it from the sets. Deletes that are still pending, an error and a later success are not fixed |
| Every rule ends | `EndsByStop` bounds each deadline. `RulesEnd`: when time goes on and the expiry check runs, every rule ends for good |
| The result table of section 6 | `ResultTable` when the unban decides, `AsDecided` when its COMMIT lands |
| The report that wrote a rule last keeps its TTL when an exact end of another report comes | `LastKeepsTTL`. An earlier report with a longer TTL can lose it |
| A write never shortens a deadline and moves it enough, and a renewal chooses a TTL at least the minimum | `NeverShorter`, `Paced`: by half a TTL, or to the stop, with the chosen playbook TTL at least the minimum. A short final deadline is allowed. A deadline is at most one TTL away, so this limits the writes |
| Renewal raises the lease bound only to a stored deadline | `LeaseRaisesStored` |

Witnesses show that the checks are not empty. TLC must refute that these are never
reached:

| Witness | Reached |
|---|---|
| `SeeShortFinal` | With TTL and minimum 4, a renewal at 2 reaches the stop at 5 with only 3 left |
| `SeeLater`, `SeeAgain` | A renewal moves a deadline, and moves the same rule twice |
| `SeeLateRenewal` | A renewal lands after the old deadline and saves the rule |
| `SeeExpirySkip`, `SeeExpirySave` | Expiry reads the old deadline, waits for the row, then skips a renewed rule or saves a withdrawal after the renewal aborts |
| `SeeRenewalWaits`, `SeeUnbanWaits` | A renewal waits for the COMMIT of an unban, and an unban for that of a renewal |
| `SeeUnbanAgain` | An unban starts over |
| `SeeTwoStores`, `SeeTwoLinks` | A second ban stores its event, or creates another rule, while that COMMIT of the first ban is in flight |
| `SeeEarlyEnd` | The end of host JSON ban B comes before B, while A is open: A ends, and B has ended when it is stored |
| `SeeEndLast`, `SeeBanLast` | A ban and its own end overlap, and either commits last |
| `SeeSameFirst`, `SeeSameLast`, `SeeOwnerLast`, `SeeOwnerFirst` | Each order in the result table |
| `SeeMixed`, `SeeAllThree` | One unban keeps one rule and ends another; one keeps, holds and withdraws |

The properties do not trust the stored end. A ghost, `over`, records that a
decision must leave evidence of an end, even when a control loses the write.
`Gone` also checks whether the source is off. Turning it back on must first
store the ends.

## Guards

| Removed | Fails |
|---|---|
| `ended holder`, `unknown holds`, `refused holds`: let an ended attack hold a rule, or one with a missing or another final answer | `NotAfterEnd` |
| `age`, `lifetime` | `NotPastStop`, `WithinLifetime` |
| `deadline`, `pause`, `withdrawal` | `NotPastDeadline`, `NotPaused`, `NotWithdrawing` |
| `deferral` | `NotDeferred`, only after an upgrade |
| `safelist`, `setting`, `policy`, `kind` | `NotSafelisted`, `NotOff`, `NotChanged`, `NotManual` |
| `turn`: a process that lost its turn, and has the old playbook, writes | `NotWithoutTurn`, `NotChanged` |
| `step`: write the stop instead of one TTL | `RightDeadline` |
| `latest stop`, `shortest ttl`: use the shortest TTL across all stops, or ignore TTL on a tie | `RightDeadline` |
| `event order`: take the higher ID when both stop and TTL tie | `RightHolder` |
| `rule lock`: a COMMIT that takes too long does not lock the rule | `LandsAsDecided` |
| `stamp`, `version`: leave `updated_at` unchanged on renewal, or skip the comparison on withdrawal | `FreshExpiry` for each |
| `check again`: trust the first read and skip every check after the lock | `NotAfterEnd`, `NotPastDeadline`, `NotPaused`, `NotDeferred`, `NotWithdrawing`, `NotSafelisted` |
| `later`, `half`, `minimum` | `NeverShorter`, `Paced`, `Paced` |
| `unknown lease`: raise the bound after an unknown commit | `LeaseRaisesStored` |
| `unban end`, `safelist end`, `setting end`, `unknown end`: do not store that end | `NotAfterEnd`; for an unban also `NoneLeft` |
| `withdraw end` | `NeverReopens` |
| `late answer`: a recovered ban clears its end | `NotAfterEnd` |
| `added end`: ignore the rows that a decision added | `NotAfterEnd` |
| `paired end`: ignore a stored unban with the ID of the ban | `NotAfterEnd` |
| `own source`, `one ban`: an unban also ends attacks of another source, or every ban when it names one | `UnbanEndsIts` |
| `late retry`: recover a ban whose TTL passes its age | `EndsByStop` |
| `keep`, `unknown keeps`, `decide locked`: withdraw a listed rule, ignore `unknown`, or decide before the rule is locked | `UnbanSpares` |
| `old keeps`: keep a rule for an attack past its age | `ResultTable` |
| `read again`: decide on the rules that were read before the locks | `ResultTable` |
| `own rules`: decide only on the selection of today | `ResultTable` |
| `last writer`: ignore a last writer without a stored end | `LastKeepsTTL` |
| `stored end`: treat a disabled source as proof the last writer ended | `LastKeepsTTL` |
| `kept ids`, `replay sets`: do not store the kept rules, or read the held ones from the present rules | `SameAnswer` |
| `replay plans`, `replay ends`: decide a replay again, or end the attacks of today | `ReplayIdle`; for the first also `SameAnswer` |
| `expiry` | `RulesEnd` |

Some guards protect less than their names suggest:

- **`old holder` is not needed.** A holder past its age adds no stop later than now,
  so `age` and `later` already refuse the renewal. The runner checks that every
  property holds without it.
- **`deferral` is needed only for rules from before renewal.** In the design, an
  unban defers only a rule that no other open or `unknown` attack lists, and a ban
  that lists it clears the deferral. `HeldHasNoHolder` checks this. The release
  that records attacks but does not renew defers a listed rule as today, and that
  rule can meet the new release. `Upgrade` starts there. That release also accepts
  a late retry, so an inherited deadline can pass the stop; it is at most one TTL
  after that retry. The upgrade runs therefore leave out `HeldHasNoHolder` and
  `EndsByStop`.
- **`setting` and `safelist`** matter only in the two overlaps above. Otherwise the
  stored end already stops the renewal.
- **`withdraw end`** changes what is shown and alerted. The rule is gone and never
  comes back, so nothing is renewed.
- **`half`** limits writes. **`minimum`** checks the selected playbook TTL,
  not the time left to the stop. A final renewal can leave less than that TTL.
  The model applies `MinTTL` only to renewal so it can exercise rules admitted
  before the minimum was raised.

## Steps and their counterparts

| Step | What it represents |
|---|---|
| `BanCheck`, `BanStore`, `BanLink`, `BanAnswer` | [`admit_ban`](../../src/api/handlers.rs) reads the pause and the safelist, stores the event, commits each rule with its ID in `outcome_mitigation_ids`, and records the answer. A missing and a `failed` answer are one state. `BanCheck` also starts the retry of a ban without a rule. `refused` is any other final answer, also one that renewed an earlier rule |
| `UnbanRead`, `UnbanAgain`, `UnbanCommit` | [`begin_unban_plan`](../../src/db/repository.rs) with the order of section 6: read, lock the ID and the rules, read again, then start over or decide |
| `Replay` | `read_unban_replay` with the three sets of the ADR |
| `PersonWithdraws`, `SafelistRead`, `SafelistAdd`, `SafelistRemove`, `Pause`, `Resume` | Requests of a person. A withdrawal decides once which attacks it ends. A safelist entry starts with what its statement can see and commits later. The entry and a pause do not wait for this controller's lifecycle lock |
| `SettingOff`, `SettingOn`, `PolicyChange` | A saved setting and a change of inventory or playbook. `PolicyChange` requires the lifecycle lock to be free. A dashboard save does not take that lock. In the controller, renewal rereads policy after the waits and holds its read guards through the decision. A source that is off has no open attack, so only turning it on adds ends |
| `RenewRead`, `RenewCommit` | Renewal in section 5: select a rule, wait for its locks, check everything again, write. Its COMMIT is known, or lands late or never |
| `Restart`, `StaleRenewal` | The process stops at any step and starts with the same or edited files. A waiting renewal can survive in a process that lost its [turn](../../docs/adr/042-controller-fence.md) |
| `Upgraded` | The release with renewal replaces the one without it |
| `Land`, `Vanish` | A COMMIT that outlived its caller takes effect later, or never. It keeps its rules locked until then |
| `Expire`, `LeaseRead`, `Tick` | The expiry check saves a withdrawal, a read sets the lease bound, and time passes |
| `ExpireRead`, `ExpireSave` | [`expire_candidates`](../../src/scheduler/reconcile.rs) reads a due row. After the lock wait, [`insert_withdrawal_on`](../../src/db/repository.rs) requires the same `updated_at` |

## Deciding functions, rule provenance and assumptions

Fifteen Rust functions decide the rules checked by this model:

- [src/api/handlers.rs](../../src/api/handlers.rs): `admit_ban`, `read_unban_replay`
- [src/db/repository.rs](../../src/db/repository.rs): `Repository::begin_ban_admission`, `Repository::unban_selection_on`, `Repository::begin_unban_plan`, `Repository::begin_withdrawal`, `Repository::end_safelisted_attacks_on`, `Repository::insert_withdrawal_on`
- [src/domain/unban.rs](../../src/domain/unban.rs): `UnbanTerms::decide`
- [src/scheduler/attacks.rs](../../src/scheduler/attacks.rs): `end_attacks_of_sources`
- [src/scheduler/renewal.rs](../../src/scheduler/renewal.rs): `renew_locked`
- [src/domain/renewal.rs](../../src/domain/renewal.rs): `RenewalPolicy::step`, `RenewalIndex::decision`
- [src/db/repository/renewal.rs](../../src/db/repository/renewal.rs): `Repository::write_renewals`
- [src/scheduler/reconcile.rs](../../src/scheduler/reconcile.rs): `ReconciliationLoop::expire_candidates`

Rule provenance by ADR section:

- Effective end, permanent `attack_ends`, paired unban, `NeverReopens`, `UnbanEndsIts`: [ADR 045 — §1 Do not tell a repeat from a retry](../../docs/adr/045-open-attacks.md#1-do-not-tell-a-repeat-from-a-retry), [§2 State](../../docs/adr/045-open-attacks.md#2-state), and [§3 What ends an attack](../../docs/adr/045-open-attacks.md#3-what-ends-an-attack)
- Maximum age, per-source `reports_end`, `NotPastStop`, `WithinLifetime`, `NotOff`, `EndsByStop`: [ADR 045 — §4 Maximum age and settings](../../docs/adr/045-open-attacks.md#4-maximum-age-and-settings)
- Renewal guards, tie-breaking (`RightHolder`, `RightDeadline`), pacing (`NeverShorter`, `Paced`), late COMMIT (`LandsAsDecided`), saved-version expiry (`FreshExpiry`), `LeaseRaisesStored`: [ADR 045 — §5 Renewal](../../docs/adr/045-open-attacks.md#5-renewal) and [Amendment 2026-12-23: renewing a shared rule](../../docs/adr/045-open-attacks.md#amendment-2026-12-23-renewing-a-shared-rule)
- Shared-rule unban selection, lock-and-reread, `UnbanSpares`, `NoneLeft`, `ResultTable`, `AsDecided`, `LastKeepsTTL`, stored-set replay (`SameAnswer`, `ReplayIdle`): [ADR 045 — §6 Two attacks on one rule](../../docs/adr/045-open-attacks.md#6-two-attacks-on-one-rule) and [ADR 036 — §4 Repeats and replays](../../docs/adr/036-unban-hold.md#4-repeats-and-replays)
- Pause control row lock (`NotPaused`): [ADR 039 — §1 Durable per-POP control row and lock order](../../docs/adr/039-pause-automated-mitigations.md#1-durable-per-pop-control-row-and-lock-order)
- Fence turn enforcement across stale controllers (`NotWithoutTurn`): [ADR 042 — Tenure, epoch, and turns](../../docs/adr/042-controller-fence.md#tenure-epoch-and-turns)

Assumptions about other systems:

- **PostgreSQL:** `READ COMMITTED` statements see all transactions committed before the statement starts; row locks (`FOR UPDATE`, `FOR UPDATE SKIP LOCKED`, `FOR SHARE` on `automation_controls`) and transaction advisory locks (`lock_unban_replay`) stay held until COMMIT or ROLLBACK, including when a client disconnects after sending COMMIT; `timestamptz` has microsecond precision so `greatest(w.t, m.updated_at + interval '1 microsecond')` produces a strictly newer timestamp on every renewal; `clock_timestamp()` advances monotonically with no controller-to-database skew modeled.
- **Detectors (FastNetMon script/host JSON, Alertmanager):** External event IDs identify one attack per `(source, external_event_id)` and match between a ban and its paired unban when the source pairs IDs; retries resend the same external event ID without mutating the victim or vector.
- **Speaker and lease keeper:** Speaker mutation races and lease expiry bounds are outside this model and covered by the [rule-ownership](../rule-ownership/README.md) and [leases](../leases/README.md) models.

## Bounds and what is left out

Two attacks on one victim, two rules, two sources. Rule 2 is a rule for another match
or the row that replaces rule 1; the model does not tell them apart. The attacks share
a source or not, and the second source can lack the setting. Each source sends its
ends in one of three ways:

| Way | An end selects | An end has the ID of its ban |
|---|---|---|
| `script`: bundled FastNetMon script | The victim | No |
| `json`: FastNetMon host JSON | The victim | Yes |
| `alert`: Alertmanager | One ban | Yes |

"Some" layouts are one source of each way, two sources with `alert`, `script` with
`json`, and `alert` with a `script` source without the setting. "All" adds every other
pair. Rule 1 can also be a blackhole or a person's rule.

The clock has whole steps: a TTL is 2, renewal starts with 1 left, and the age is 3. A
running ban or unban takes no time. `later` and `half` need a finer clock with a TTL of
4. With TTL 4 and minimum 3, a final renewal can leave less than the minimum.
With TTL 2 and minimum 3, an existing rule cannot renew.
`SecondTTL` defaults to 0 (use the first TTL). With one rule
and one Alertmanager source the runner also checks TTLs 2 and 4 in both orders
at age 7, and equal TTLs. Attack numbers stand for UUID order. A new attack
arrives at step 0 or 1. A failed ban without a rule can
be sent again up to step 4, and time goes on until the last deadline has passed.
`Budget` limits operator changes, restarts and lost or failed commits together.
Undoing a change is free.

`SplitExpiry` adds the race with an outstanding renewal for one rule and
one Alertmanager source. The lifecycle lock excludes new local writers.
The reader can see the old row while the renewal holds its lock. A
counter models a distinct `updated_at` for each renewal. `Land` changes
the counter and deadline together. `Vanish` changes neither. The waiting
withdrawal compares versions even if time has passed both deadlines.
The ordinary expiry action covers a new check after either outcome.
PostgreSQL tests still need to show that the timestamps differ at database
precision.

Not modeled:

- the code, SQL, and isolation inside one statement; a transaction takes effect at
  once, or later as a whole while it keeps its locks;
- time between the last check of a renewal and the moment its COMMIT is sent (it can
  take any time to land), and differences between
  the clocks of the controller and the database;
- the lease itself, and a bound that a deferral lowers: see the
  [lease model](../leases/README.md); the speaker, and a late add or delete. `Expire`
  ends at the saved withdrawal; the [first model](../rule-ownership/README.md) covers
  the rest;
- the interval before fence loss is detected (`StaleRenewal` starts after
  detection); other POPs, except for their safelist
  entries; and the change between dry-run and enforced, which startup treats like
  an edited setting; and a setting or mode that is changed and changed back over two
  starts before one pass has finished;
- the identity of a second POP, and the check of the mode of an attack;
- the revision of a pause: a pause and a resume between the check of a ban and its
  write look like no pause;
- different policies or ages per holder or action, and how an attack past
  its age is shown;
- different hold times: each rule of an unban is held or not, for one step;
- a target that an unban refuses, and a delete that fails and succeeds later;
- a person's extension, quotas, corroboration, direction and vector selection, and
  reports without an ID;
- coverage, alerts, metrics, and the load and batch limits of section 5.

Three rules are checked only without operator changes and for one source. With more
than two attacks, or more than one COMMIT in flight next to a safelist entry, nothing
is claimed. Three attacks can show what two cannot: a report without the setting asks
for a long TTL, a shorter one writes last, and an unban then ends the rule early.

## What the code of renewal must still show

The model cannot check these. They add to the bars of slice 2 in the ADR.

- Every query uses the same effective end, also after a lost reply, a restart, an
  edited file and a changed mode. A read that fails or is incomplete renews nothing.
- Every query checks POP, source, victim, vector, direction and the event itself. Every
  writer checks its turn, also when two full controllers change places.
- After the last wait, one statement checks the database clock and every condition of
  section 5. The renewal decision and its SQL store both check the chosen playbook TTL
  against the minimum, not the deadline after clipping to the stop.
- A rule and its link commit together. A link of an attack with a missing or `refused`
  answer protects the rule from another unban and never renews it.
- A new-style replay keeps the status, the three sets and the pending operation
  IDs after expiry, a reclaimed or replaced rule and a retry, with real hold
  times, three writers and different TTLs and ages. Old and all-off records
  retain ADR 036 replay semantics; the model checks only the new replay.
- A renewal writes the deadline and `updated_at` together, without a speaker call or an
  audit entry. Tests cover a late COMMIT against a waiting expiry, and an unknown lease
  bound.
- Renewal runs independently of expiry. Selection takes no lifecycle lock.
  A nonempty selection queues for the lock, then rereads the selected rules
  before committing in batches. Each check, successful or not, is followed by
  a one-second pause. A busy row skipped by `FOR UPDATE SKIP LOCKED` can be
  selected again on the next check.

### Measured runs

Before the 2026-12-23 shared-rule amendment, OpenJDK 21, four TLC workers,
on a busy shared host. The bounded check took
122 seconds. All 27 actions were reached, and each of the 45 guards has a control that
fails or, for `old holder`, a run without it that holds. 78 expected failures were
caught, witnesses and limits included. "Changes" is `Budget`. "Some" is the layouts
above, "one" is a shared source with `alert`.

| Bounds | Layouts | Rules | Changes | Distinct states | Seconds |
|---|---|---:|---:|---:|---:|
| Base | some | 2 | 0 | 356,138 | 6 |
| Base | some | 1 | 1 | 1,653,876 | 22 |
| Age 5, lifetime 4 | some | 1 | 0 | 67,887 | 1 |
| Lease bound | one | 1 | 1 | 377,712 | 10 |
| Upgrade, with `RulesEnd` | one | 1 | 1 | 456,064 | 36 |

The earlier deep runs took 26 minutes with at most 23,533,716 distinct states
and 1.3 GB of state files. Those runs preceded the change that added an end
without a lock for the ban.

After the shared-rule amendment and saved-version check, 2026-12-23,
OpenJDK 21.0.13.1, TLC 1.7.4, four workers. The normal run reached all
29 actions and covered 51 guard switches, including the redundant `old
holder` check. It caught 86 expected failures, including the witnesses
and documented limits. Totals sum distinct states across separate graphs.

| Case | Distinct states | Seconds |
|---|---:|---:|
| Saved version, age 3 | 237,523 | 8 |
| Saved version, age 5 (deep) | 580,303 | 10 |
| Largest deep graph, two changes and one source | 31,128,762 | 711 |
| Normal recipe, including controls | 3,337,604 | 180 |
| Deep recipe | 84,396,338 | 2,098 |
