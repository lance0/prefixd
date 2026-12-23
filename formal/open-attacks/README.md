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

Three rules in the ADR come from this model, and its results rest on them. The
switch in parentheses removes one. Without the first or the second, `NotAfterEnd`
fails; without the third, `SameAnswer` fails.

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
   section 6).** The replay of
   [ADR 036](../../docs/adr/036-unban-hold.md#4-repeats-and-replays) reads the
   present rule: an unban first answers `unban_deferred`, and its replay answers
   `withdrawn` once the rule has ended or a new ban has reclaimed it.

### Limits that no guard removes

The runner requires a trace for each, so this list cannot go stale unnoticed.

- **`StopStays`.** The stop can move back. A and B hold a rule, a renewal uses the
  later stop of B, and B ends. The deadline stays, so the rule can outlive the
  stop of A, by less than one TTL. It never outlives the latest stop that any of
  its attacks gave it (`EndsByStop`).
- **`EntryEndsAll`.** A safelist entry from another POP can commit after a ban read
  the safelist and before its event is stored. It then ends nothing, and the
  attack opens. No rule is renewed while the entry exists. If the entry is
  removed before the deadline, renewal goes on.
- **`OffEndsAll`.** The insert of a ban can still be in flight when its setting is
  turned off. The row lands later, a retry recovers the ban, and it opens. No rule
  is renewed while the setting is off. After it is on again, renewal goes on.

## Properties

| Requirement | Property |
|---|---|
| No renewal after the attacks ended | `NotAfterEnd`: at the write, an attack that lists the rule is open and no decision has ended it |
| No renewal past the stop or the deadline, or while paused, deferred or withdrawing | `NotPastStop`, `WithinLifetime`, `NotPastDeadline`, `NotPaused`, `NotDeferred`, `NotWithdrawing` |
| No renewal while safelisted, with the setting off, for a changed customer or playbook, or of a blackhole or a person's rule | `NotSafelisted`, `NotOff`, `NotChanged`, `NotManual` |
| No unban shortens or withdraws a rule that another open or `unknown` attack lists | `UnbanSpares` |
| An unban leaves no renewable rule of its source behind when no other attack lists it | `NoneLeft` |
| An ended attack never becomes open again | `NeverReopens` |
| A replayed unban gives the same answer | `SameAnswer` |
| Every rule ends | `EndsByStop` bounds each deadline. `RulesEnd`: when time goes on and the expiry check runs, every rule ends for good |
| The result table of section 6 | `ResultTable` when the unban decides, `AsDecided` when its COMMIT lands, and `OthersKeepTTL`. `SeeSameFirst`, `SeeSameLast`, `SeeOwnerLast`, `SeeOwnerFirst` and `SeeMixed` show that each order is reached, and that one unban can keep one rule and end another |
| A write never shortens a deadline and buys enough time | `NeverShorter`, `Paced` |
| The lease bound follows stored deadlines only | `LeaseStored` |

The properties do not trust the stored end. A ghost, `over`, records that a
decision ended the attack, also when a control loses the write.

## Guards

| Removed | Fails |
|---|---|
| `holder`, `unknown holds`: a holder must be open, and an `unknown` attack holds nothing | `NotAfterEnd` |
| `age`, `lifetime` | `NotPastStop`, `WithinLifetime` |
| `deadline`, `pause`, `withdrawal` | `NotPastDeadline`, `NotPaused`, `NotWithdrawing` |
| `deferral` | `NotDeferred`, only after an upgrade |
| `safelist`, `setting`, `policy`, `kind` | `NotSafelisted`, `NotOff`, `NotChanged`, `NotManual` |
| `turn`: a process that lost its turn still has the old playbook | `NotChanged` |
| `check again`: trust the first read and skip the check after the lock | `NotAfterEnd`, `NotPastDeadline`, `NotPaused`, `NotDeferred`, `NotWithdrawing`, `NotSafelisted` |
| `later`, `half`, `minimum` | `NeverShorter`, `Paced`, `Paced` |
| `unknown lease`: raise the bound after an unknown commit | `LeaseStored` |
| `unban end`, `safelist end`, `setting end`, `startup end`, `unknown end`: do not store that end | `NotAfterEnd`; for an unban also `NoneLeft` |
| `withdraw end` | `NeverReopens` |
| `late answer`: a recovered ban clears its end | `NotAfterEnd` |
| `early end`, `id lock`: do not look for an earlier end, or look without the lock | `NotAfterEnd` |
| `late retry`: recover a ban whose TTL passes its age | `EndsByStop` |
| `keep`, `unknown keeps`, `decide locked`: withdraw a listed rule, ignore `unknown`, or decide before the rule is locked | `UnbanSpares` |
| `own rules`: decide only on the selection of today | `ResultTable` |
| `last writer`: ignore a last writer without a stored end | `OthersKeepTTL` |
| `kept ids`, `replay sets`, `replay plans`: decide a replay from present holders or rules, or plan it again | `SameAnswer` |
| `expiry` | `RulesEnd` |

Some guards protect less than their names suggest:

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
| `UnbanRead`, `UnbanCommit` | `plan_unban` and [`begin_unban_plan`](../../src/db/repository.rs). An unban names its source or, for Alertmanager, one exact ID |
| `Replay` | `read_unban_replay` with the kept IDs of the ADR |
| `PersonWithdraws`, `SafelistAdd`, `SafelistRemove`, `Pause`, `Resume` | Requests of a person. A safelist entry and a pause do not wait for this controller's lifecycle lock |
| `SettingOff`, `SettingOn`, `PolicyChange` | A saved setting, and a change of inventory or playbook. They take the lifecycle lock |
| `RenewRead`, `RenewCommit` | Renewal in section 5: select a rule, wait for its locks, check everything again, write. The commit is known, or unknown and stored or not |
| `Restart`, `StaleRenewal` | The process stops at any step and starts with the same or edited files. A waiting renewal can survive in a process that lost its [turn](../../docs/adr/042-controller-fence.md) |
| `Upgraded` | The release with renewal replaces the one without it |
| `Land`, `Vanish` | A COMMIT that outlived its caller takes effect later, or never. It keeps its row locks until then |
| `Expire`, `LeaseRead`, `Tick` | The expiry check saves a withdrawal, a read sets the lease bound, and time passes |

## Bounds and what is left out

Two attacks on one victim, two rules, two sources. The attacks share a source or
not, an unban names a source or an exact ID, and the second source can lack the
setting. Rule 1 can also be a blackhole or a person's rule. The clock has whole
steps: a TTL is 2, renewal starts with 1 left, and the age is 3. A running ban or
unban takes no time. `later`, `half`
and `minimum` need a finer clock with a TTL of 4. A new attack arrives at step 0 or
1. A failed ban without a rule can be sent again up to step 4, and time goes on
until the last deadline has passed. `Budget` limits
operator changes, restarts and lost or failed commits together. Undoing a change
is free.

Not modeled:

- the code, SQL, and isolation inside one statement; a transaction takes effect at
  once, or later as a whole while it keeps its locks;
- time between the last check of a renewal and its COMMIT, and differences between
  the clocks of the controller and the database;
- the speaker, a late add or delete, and the lease itself. `Expire` ends at the
  saved withdrawal; the [first model](../rule-ownership/README.md) covers the rest;
- fence loss, except for one stale renewal; other POPs, except for their safelist
  entries; and the change between dry-run and enforced, which startup treats like
  an edited setting;
- a second rule row for the same match, two actions with different ages, a person's
  extension, quotas, corroboration, direction and vector selection, and reports
  without an ID;
- coverage, alerts, metrics, and the load and batch limits of section 5.

With more than two attacks or rules, or more than one COMMIT in flight, nothing is
claimed.

### Measured runs

2026-12-22, OpenJDK 21, four TLC workers, on a busy shared host. The runner took
203 seconds with one control at a time (`JOBS=1`). The previous revision of this
model took 3 minutes 10 seconds as a hosted CI job, with four controls at once. All
25 actions were reached, and each of the 37 guards has a control that fails: 52
expected failures in total. "Changes" is `Budget`. "All" means the five source
layouts, "one" a shared source with exact IDs.

| Bounds | Layouts | Rules | Changes | Distinct states | Seconds |
|---|---|---:|---:|---:|---:|
| Base | all | 2 | 0 | 261,705 | 7 |
| Base | all | 1 | 1 | 1,118,054 | 24 |
| Lease bound | one | 1 | 1 | 276,008 | 8 |
| Upgrade | one | 1 | 1 | 322,951 | 9 |
| `RulesEnd` | one | 1 | 1 | 151,942 | 10 |
| `RulesEnd`, upgrade | one | 1 | 1 | 322,951 | 20 |
| Deep | all | 2 | 1 | 9,336,884 | 264 |
| Deep | all | 1 | 2 | 12,391,020 | 324 |
| Deep | one | 2 | 2 | 15,577,294 | 513 |
| Deep, upgrade | one | 2 | 1 | 2,384,134 | 73 |
| Deep, age 4 | all | 1 | 1 | 1,730,575 | 34 |
| Deep, `RulesEnd` | one | 2 | 1 | 1,308,601 | 124 |

The deep runs took 23 minutes and at most 0.8 GB of state files. Two rules and two
changes together were checked for one layout only.
