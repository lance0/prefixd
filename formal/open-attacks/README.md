# How long does an attack keep its rule?

Run `just check-open-attacks` from the repository root; CI runs it too. It needs
what the [first model](../rule-ownership/README.md) needs and uses the same
[launcher](../tlc.sh), with TLA+ tools 1.7.4 checked by SHA-256.
`just check-open-attacks-deep` checks larger bounds and is not a CI job. It
writes its states under `TMPDIR`. `JOBS` sets how many controls run at once (4),
and `SHOW_TRACES=1` prints the trace of each expected failure.

[The model](OpenAttacks.tla) checks the design of
[ADR 045](../../docs/adr/045-open-attacks.md), sections 3 to 6, before renewal is
built. It does not prove the code. [The runner](check.sh) varies the
[base settings](OpenAttacks.cfg). The design must satisfy every property. Then
each guard is removed once, and the named property must fail. The runner also
fails if an action is never reached, if a guard has no control, or if a control
ends in a timeout, a parse error or another failure.

## What the model found

These rules in the ADR come from this model or its review, and its results rest on
them. The switch in parentheses removes one.

1. **A ban can miss its own end (`id lock`).** A resolve arrives before its ban.
   Its COMMIT takes too long, so the request ends and frees the lifecycle lock.
   The ban arrives, finds no stored end, creates its rule and opens. Then the
   resolve commits. It saw no ban, so it ended nothing, and a resend is only a
   replay. The rule is renewed up to the maximum age. The insert of a ban
   therefore takes the lock that an unban with the same ID already takes, and
   looks for the end after that (section 3).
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
   unban reads no rule and then waits for the event of that ban. The COMMIT lands.
   An unban that decides on its first set ends the attack and leaves the rule. A
   rule must be locked before an event, so the unban starts over when the set grew.
5. **A renewal keeps its locks until its COMMIT lands (`rule lock`, `event lock`,
   section 5).** The renewal is judged when it decides. A COMMIT that lands later
   writes that decision (`LandsAsDecided`), even after the old deadline, if expiry
   did not have the row first. `SeeLateRenewal` shows this, and `RulesEnd` that the
   rule still ends. Expiry compares `updated_at`, so a renewal must write it.

### Limits that no guard removes

The runner requires a trace for each, so this list cannot go stale unnoticed.

- **`StopStays`.** The stop can move back. A and B hold a rule, a renewal uses the
  later stop of B, and B ends. The deadline stays, so the rule can outlive the
  stop of A, by less than one TTL. It never outlives the latest stop that any of
  its attacks gave it (`EndsByStop`).
- **`EntryEndsStored`, `EntryEndsAll`.** A safelist entry from another POP ends the
  attacks that its statement can see. A ban whose event is stored after that
  statement started is missed, also if its event commits before the entry. The attack
  opens. No rule is renewed while the entry exists. If the entry is removed before
  the deadline, renewal goes on.
- **`OffEndsAll`.** The insert of a ban can still be in flight when its setting is
  turned off. The row lands later, a retry recovers the ban, and it opens. No rule
  is renewed while the setting is off. After it is on again, renewal goes on.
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
| No unban shortens or withdraws a rule that another open or `unknown` attack lists | `UnbanSpares` |
| An unban leaves no renewable rule of its source behind when no other attack lists it | `NoneLeft` |
| Only the process with the turn renews | `NotWithoutTurn` |
| A renewal whose COMMIT lands late writes what it decided, on a live rule with an attack that has not ended | `LandsAsDecided` |
| An ended attack never becomes open again | `NeverReopens` |
| A replayed unban gives the same answer | `SameAnswer` for the status and the three sets of rule IDs, `NoNewWork` for the rules and attacks. Deletes that are still pending, an error and a later success are not fixed |
| Every rule ends | `EndsByStop` bounds each deadline. `RulesEnd`: when time goes on and the expiry check runs, every rule ends for good |
| The result table of section 6 | `ResultTable` when the unban decides, `AsDecided` when its COMMIT lands |
| The report that wrote a rule last keeps its TTL when an exact end of another report comes | `LastKeepsTTL`. An earlier report with a longer TTL can lose it |
| A write never shortens a deadline and moves it enough | `NeverShorter`, `Paced`: by half a TTL, or to the stop. A deadline is at most one TTL away, so this limits the writes |
| Renewal raises the lease bound only to a stored deadline | `LeaseRaisesStored` |

Witnesses show that the checks are not empty. TLC must refute that these are never
reached:

| Witness | Reached |
|---|---|
| `SeeLater`, `SeeAgain` | A renewal moves a deadline, and moves the same rule twice |
| `SeeLateRenewal` | A renewal lands after the old deadline and saves the rule |
| `SeeRenewalWaits`, `SeeUnbanWaits` | A renewal waits for the COMMIT of an unban, and an unban for that of a renewal |
| `SeeUnbanAgain` | An unban starts over |
| `SeeEarlyEnd` | The end of host JSON ban B comes before B, while A is open: A ends, and B is stored as ended |
| `SeeSameFirst`, `SeeSameLast`, `SeeOwnerLast`, `SeeOwnerFirst` | Each order in the result table |
| `SeeMixed`, `SeeAllThree` | One unban keeps one rule and ends another; one keeps, holds and withdraws |

The properties do not trust the stored end. A ghost, `over`, records that a
decision ended the attack, also when a control loses the write.

## Guards

| Removed | Fails |
|---|---|
| `ended holder`, `unknown holds`, `refused holds`: let an ended attack hold a rule, or one with a missing or another final answer | `NotAfterEnd` |
| `age`, `lifetime` | `NotPastStop`, `WithinLifetime` |
| `deadline`, `pause`, `withdrawal` | `NotPastDeadline`, `NotPaused`, `NotWithdrawing` |
| `deferral` | `NotDeferred`, only after an upgrade |
| `safelist`, `setting`, `policy`, `kind` | `NotSafelisted`, `NotOff`, `NotChanged`, `NotManual` |
| `turn`: a process that lost its turn, and has the old playbook, writes | `NotWithoutTurn`, `NotChanged` |
| `rule lock`, `event lock`: a COMMIT that takes too long does not lock the rule or its events | `LandsAsDecided` |
| `check again`: trust the first read and skip every check after the lock | `NotAfterEnd`, `NotPastDeadline`, `NotPaused`, `NotDeferred`, `NotWithdrawing`, `NotSafelisted` |
| `later`, `half`, `minimum` | `NeverShorter`, `Paced`, `Paced` |
| `unknown lease`: raise the bound after an unknown commit | `LeaseRaisesStored` |
| `unban end`, `safelist end`, `setting end`, `startup end`, `unknown end`: do not store that end | `NotAfterEnd`; for an unban also `NoneLeft` |
| `withdraw end` | `NeverReopens` |
| `late answer`: a recovered ban clears its end | `NotAfterEnd` |
| `early end`, `id lock`: do not look for an earlier end, or look without the lock | `NotAfterEnd` |
| `late retry`: recover a ban whose TTL passes its age | `EndsByStop` |
| `keep`, `unknown keeps`, `decide locked`: withdraw a listed rule, ignore `unknown`, or decide before the rule is locked | `UnbanSpares` |
| `old keeps`: keep a rule for an attack past its age | `ResultTable` |
| `read again`: decide on the rules that were read before the locks | `ResultTable` |
| `own rules`: decide only on the selection of today | `ResultTable` |
| `last writer`: ignore a last writer without a stored end | `LastKeepsTTL` |
| `kept ids`, `replay sets`: do not store the kept rules, or read the held ones from the present rules | `SameAnswer` |
| `replay plans`: decide a replay again | `SameAnswer`, `NoNewWork` |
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
- **`half` and `minimum`** limit writes. They protect no traffic. With a minimum
  TTL of half a TTL or more, `later` follows from them.

## Steps and their counterparts

| Step | What it represents |
|---|---|
| `BanCheck`, `BanStore`, `BanLink`, `BanAnswer` | [`admit_ban`](../../src/api/handlers.rs) reads the pause and the safelist, stores the event, commits each rule with its ID in `outcome_mitigation_ids`, and records the answer. A missing and a `failed` answer are one state. `BanCheck` also starts the retry of a ban without a rule. `refused` is any other final answer, also one that renewed an earlier rule |
| `UnbanRead`, `UnbanAgain`, `UnbanCommit` | `plan_unban` and [`begin_unban_plan`](../../src/db/repository.rs) with the order of section 6: read, lock the ID, rules and events, read again, then start over or decide |
| `Replay` | `read_unban_replay` with the three sets of the ADR |
| `PersonWithdraws`, `SafelistRead`, `SafelistAdd`, `SafelistRemove`, `Pause`, `Resume` | Requests of a person. A withdrawal decides once which attacks it ends. A safelist entry starts with what its statement can see and commits later. The entry and a pause do not wait for this controller's lifecycle lock |
| `SettingOff`, `SettingOn`, `PolicyChange` | A saved setting, and a change of inventory or playbook. They take the lifecycle lock |
| `RenewRead`, `RenewCommit` | Renewal in section 5: select a rule, wait for its locks, check everything again, write. Its COMMIT is known, or lands late or never |
| `Restart`, `StaleRenewal` | The process stops at any step and starts with the same or edited files. A waiting renewal can survive in a process that lost its [turn](../../docs/adr/042-controller-fence.md) |
| `Upgraded` | The release with renewal replaces the one without it |
| `Land`, `Vanish` | A COMMIT that outlived its caller takes effect later, or never. It keeps its row locks until then |
| `Expire`, `LeaseRead`, `Tick` | The expiry check saves a withdrawal, a read sets the lease bound, and time passes |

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
running ban or unban takes no time. `later`, `half` and `minimum` need a finer clock
with a TTL of 4. A new attack arrives at step 0 or 1. A failed ban without a rule can
be sent again up to step 4, and time goes on until the last deadline has passed.
`Budget` limits operator changes, restarts and lost or failed commits together.
Undoing a change is free.

Not modeled:

- the code, SQL, and isolation inside one statement; a transaction takes effect at
  once, or later as a whole while it keeps its locks;
- time between the last check of a renewal and its COMMIT, and differences between
  the clocks of the controller and the database;
- a lease bound that a deferral lowers and a read that is older than that
  ([ADR 036](../../docs/adr/036-unban-hold.md#5-bounds)); the speaker, a late add or
  delete, and the lease itself. `Expire` ends at the
  saved withdrawal; the [first model](../rule-ownership/README.md) covers the rest;
- fence loss, except for one stale renewal; other POPs, except for their safelist
  entries; and the change between dry-run and enforced, which startup treats like
  an edited setting;
- the identity of a second POP, and the check of the mode of an attack;
- the revision of a pause: a pause and a resume between the check of a ban and its
  write look like no pause;
- a policy, TTL or age of its own for each holder or action, and the display of an age
  end, which the next pass stores;
- different hold times: each rule of an unban is held or not, for one step;
- a target that an unban refuses, and a delete that fails and succeeds later;
- a person's extension, quotas, corroboration, direction and vector selection, and
  reports without an ID;
- coverage, alerts, metrics, and the load and batch limits of section 5.

Three rules are checked only without operator changes and for one source. With more
than two attacks, or more than one COMMIT in flight next to a safelist entry, nothing
is claimed. Three attacks can show what two cannot: a report without the setting asks
for a long TTL, a shorter one writes last, and an unban then ends the rule early.

### Measured runs

2026-12-23, OpenJDK 21, four TLC workers, on a busy shared host. The runner took 190
seconds with one control at a time (`JOBS=1`). All 27 actions were reached, and each
of the 43 guards has a control that fails or, for `old holder`, a run without it that
holds. 71 expected failures were caught, witnesses and limits included. "Changes" is
`Budget`. "Some" and "all" are the layouts above, "one" is a shared source with
`alert`.

| Bounds | Layouts | Rules | Changes | Distinct states | Seconds |
|---|---|---:|---:|---:|---:|
| Base | some | 2 | 0 | 327,085 | 5 |
| Base | some | 1 | 1 | 1,347,699 | 15 |
| Lease bound | one | 1 | 1 | 296,031 | 6 |
| Upgrade, with `RulesEnd` | one | 1 | 1 | 345,510 | 25 |
| Deep | all | 2 | 0 | 962,598 | 14 |
| Deep | some | 2 | 1 | 12,982,259 | 266 |
| Deep | all | 1 | 1 | 3,879,572 | 42 |
| Deep | some | 1 | 2 | 17,423,592 | 281 |
| Deep | one | 2 | 2 | 22,424,251 | 870 |
| Deep | one | 3 | 0 | 304,455 | 13 |
| Deep, upgrade, with `RulesEnd` | one | 2 | 1 | 2,886,559 | 432 |
| Deep, age 4 | some | 1 | 1 | 2,073,212 | 26 |

The deep runs took 33 minutes and at most 1.3 GB of state files. The ones for one
layout still collected coverage then, which they no longer do.
