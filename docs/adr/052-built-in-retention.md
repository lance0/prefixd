# ADR 052: Built-in retention for events and audit rows

**Proposed, 2026-12-26. Design only.** The manual SQL remains the manual option until built.

## Context

`events` and `audit_log` grow without bound. The [Database Growth](../how-to/troubleshooting.md#database-growth) section gives one SQL transaction and `VACUUM ANALYZE`, run by hand: locks
and WAL scale with the backlog, an interrupted run keeps nothing, and no setting, worker or metric shows
whether it ran. `operations_incidents` and `observed_rules` keep their own 30-day bounded cleanup
(100 and 1,000 rows per pass).

Events and audit rows belong to the whole database, but the fence belongs to one POP and speaker (`controller_owner` in
`src/domain/speaker_target.rs`); one database can serve several POPs. Cleaning from every active controller, or with each
controller's own days, would delete rows too early or race. Ended rules are not in v1: every current
`expired`/`withdrawn` mitigation is written by `finish_withdrawal`, which requires a `withdrawal_requests` row (`src/db/repository.rs`), and `flowspec_announcements` has no current writer;
ledger age needs its own design.

## Decision

### Scope, settings and one cleaner per database

Retention is a database-wide policy built from each location's settings. Each active controller
refreshes its `retention_policies` row keyed by POP on activation, reload and heartbeat, with TTL
`3 * interval_seconds` (at least 180 s); only POPs in `speaker_pop_bindings` count. The cleaner
takes the longest time for each class across every location: maximum day count; `keep`,
`enabled: false`, a missing/expired/stale/unreadable row, or empty/unknown membership keeps that
class for the whole database (all classes if disabled). Every effective-policy change (activation,
reload, POP registration/removal, takeover) and deletion batch serialize on a database-wide policy
advisory lock: a change holds it exclusive after writing; a batch holds it shared for its whole
transaction and computes effective policy inside it. A new active controller overwrites its POP
row before cleaning, so an old policy cannot survive takeover; an expired/unreadable row stays
unknown and blocks that class. Log the blocking POP and reason and show both in authenticated health detail.
For a permanently closed POP, drain its work, stop its controllers and mark its policy retired under both its free controller fence and the exclusive policy lock; exclude it until reactivation, preserving the speaker binding and history.

```yaml
retention:
  enabled: false            # off by default
  events_days: 7            # other events; positive days or keep
  outgoing_events_days: 90  # sent_pps IS NOT NULL; positive days or keep
  audit_days: keep          # audit evidence; keep unless configured
  batch_size: 1000
  interval_seconds: 60
```

**Off by default:** an upgrade must not delete history existing deployments chose not to prune.
`audit_days: keep` is default because audit rows record who changed protection and are read by rollback;
when enabled, defaults match documented ages and [ADR 050](050-outgoing-attacks.md).

Exactly one active controller cleans: it holds its active POP fence
([ADR 042](042-controller-fence.md)) **and** a database-wide session advisory lock tagged
`prefixd-retention\0` on a dedicated connection. All retention work (policy read, locks, cursor
batch, guards, orphan cleanup, COMMIT) uses only that connection, never a pooled one; a
standby/non-holder runs none. If the session, lock or active fence is lost, stop and close it; never
delete on another connection, and cancellation cannot undo a COMMIT already sent. Another active
controller may acquire the lock.

### Limits, locks and clock risk

A pass runs about every `interval_seconds`, deleting at most one `batch_size` batch per configured class; each batch is one
short transaction. Initial `lock_timeout` is 1 s and `statement_timeout` 30 s; a timeout aborts before commit and retries the same
cursor. Repeated timeouts stall visibly and the operator lowers `batch_size`. A DELETE still takes a `ROW EXCLUSIVE` table
lock and row locks for the statement; it blocks DDL and conflicting row writes, not ordinary reads.
Timeouts bound waits, not work. Age compares the database clock with controller-written timestamps: a
forward clock step can make newer rows look old, a backward step delays deletion. Reference guards
survive clock steps; configured days do not. Hosts need synchronized clocks; a clock jump is a deletion
risk to weigh.

### What a batch may delete

Events older than the effective class age (90 days for `sent_pps IS NOT NULL`, otherwise `events_days`) are deleted only when no kept
mitigation names the event in `triggering_event_id`, `last_event_id` or `deferred_unban_event_id` or is named by the event's `outcome_mitigation_ids`, and the event is not in
`signal_group_events` or referenced by `observed_rules.event_id`, and passes the pause guard. V1 keeps every mitigation, so a row any kept rule
names in any column stays, including `outcome_mitigation_ids`. A paused event stays unless every `automation_paused_events` row for it has an `automation_controls`
row with `revision > paused.revision` (its pause ended); a missing control row is unknown and keeps the event. Exact SQL,
matching the manual procedure in [Database Growth](../how-to/troubleshooting.md#database-growth):

```sql
AND (
  e.outcome IS DISTINCT FROM 'paused'
  OR (EXISTS (SELECT 1 FROM automation_paused_events p WHERE p.event_id = e.event_id)
      AND NOT EXISTS (
        SELECT 1 FROM automation_paused_events p WHERE p.event_id = e.event_id
          AND NOT EXISTS (
            SELECT 1 FROM automation_controls c
            WHERE c.pop = p.pop AND c.revision > p.revision))))
```

A negative-control test must prove a paused event with no control row survives and a resumed
pause is eligible. Deleting a report forgets its event ID: a detector that sends the same ban or unban
again after retention reports something new; the ban can create a rule and the unban can end a newer
one. Attacks are not exempt (open attacks are at most 24 hours old). Orphan `attack_ends` and
`automation_paused_events` are removed in bounded batches.

Audit rows older than `audit_days` are deleted only when that class is not `keep`. Never delete rollback receipts:
exempt every row with `action = 'rollback.apply' OR target_type = 'rollback'` (their lookup in `src/bin/prefixdctl/rollback/receipt.rs` must stay intact). Also exempt every safelist-removal row (`target_type = 'safelist' AND action = 'safelist_remove'`): `src/fence.rs` compares their count per prefix with the count at startup, so deleting an old removal and recording a new one can restore the same count and make a controller taking over import a removed entry again. Other audit readers work on retained rows: `src/bin/prefixdctl/rollback.rs` activity and fingerprint (`max(timestamp)`, `count(*)`) and the API audit list and action filter (`list_audit_filtered`, `audit_actions` in `src/db/repository.rs`) shrink with audit history; `automatic_withdrawals` (`src/db/repository.rs`) withholds the replacement reason from non-operators once its pre-ledger `withdraw` rows are gone, while new rows use `withdrawal_requests`. V1 never deletes any `withdrawal_requests`, `flowspec_announcements` or
mitigation row.

Candidates are locked with `FOR UPDATE SKIP LOCKED`; after taking row locks the batch rechecks every guard in a fresh READ
COMMITTED snapshot. Real event references without foreign keys (mitigation event columns, `signal_group_events`, `automation_paused_events`, `observed_rules.event_id`, event `outcome_mitigation_ids`)
are serialized: a writer adding one takes `FOR KEY SHARE` on the referenced row and does nothing if it is
missing. Rules added by hand carry a made-up event ID with no `events` row (`src/api/handlers/manual_flowspec.rs:362`, `src/api/handlers.rs:5752`, `Mitigation::from_intent_at`); the intent and row mark that reference as synthetic (for example `EventReference::Synthetic` beside `EventReference::Stored`), so writers skip the lock and missing-row refusal for it instead of refusing valid rules. Real references keep the lock-and-refuse rule. A batch cursor `(time, id)` advances past examined/skipped rows and wraps to the oldest row when a pass
exhausts; policy changes and restarts start oldest.

### Online index build

Do **not** put these indexes in a startup transaction: on PostgreSQL 16 with 1,000,000 rows per table, one
transaction building all eight then-proposed indexes held SHARE and blocked a concurrent event INSERT
for 14.16 s. V1 adds a non-transactional migration form: one `CREATE INDEX CONCURRENTLY` per file, never inside a transaction,
recorded only after the index is valid; startup verifies exact definition (name, columns, predicate): a
valid exact match is skipped, an INVALID match is dropped and rebuilt, and a preexisting differently
defined index is reported and never dropped. Remaining measured
step times on 1M rows (transactional figures; concurrent builds take two scans and can be slower, but do
not block writes): `events(ingested_at, event_id)` 1.84 s; `signal_group_events(event_id)` 0.18 s; `mitigations(triggering_event_id)` 2.67 s; `mitigations(last_event_id)` 0.62 s; partial `mitigations(deferred_unban_event_id)` 0.12 s; `audit_log(timestamp, audit_id)` 5.70 s; `automation_paused_events(event_id)`
<0.01 s. On a large database the operator can run the same `CREATE INDEX CONCURRENTLY` statements
one at a time during low load before upgrading/enabling, verify `indisvalid`, and let migration see
them; each step is interruptible and repeatable. Splitting into transactional startup migrations is
rejected (each would still hold SHARE).

Measured on PostgreSQL 16-alpine, 1M rows each in `events`, `audit_log` and `mitigations`, 100k completed + 1k pending
requests, 1k announcements, one concurrent writer committing 2 inserts + 20 ms sleep (230 inserts during
the run), under hostlock/`taskset`: 1,000-row keyset batches events 756, 1664, 2679, 2001, 4731 ms (median
2001 ms); audit 104, 207, 810, 2212, 606 ms (median 606 ms). Writer inserts stayed at median 15-16 ms
(max 447 ms events, 632 ms audit), no failures. These are
**proxy timings, not the final strict batch**: `batches.sql` predates the missing-control pause guard,
`observed_rules` and `outcome_mitigation_ids` guards, rollback-receipt exemption and the fresh-snapshot recheck under candidate locks;
final timings may be higher. Observations are not upper bounds; a repeatedly timed-out batch must be
visible and `batch_size` lowered. Old PostgreSQL 18 proxy numbers are withdrawn.

### Readers, reports and visibility

After cleanup, address history (`GET /v1/ip/{ip}/history`) and the incident report see only retained events. Reports of a rule
(`GET /v1/events?mitigation_id=`) lose only events no kept rule names; only unprotected event links can disappear while events named
by a kept rule stay. Outgoing reports last 90 days, other events default 7. Audit stays unless
configured; rollback receipts and safelist-removal rows remain, but other older audit rows disappear if `audit_days` is set (mitigations stay in
v1, so the audit list's mitigation IP join still resolves; rollback fingerprint/activity inputs shrink
as audit history shrinks).

Expose `prefixd_retention_deleted_rows_total{class="events|outgoing_events|audit"}` and `prefixd_retention_last_success_timestamp_seconds{class}` (last committed batch); a stale timestamp or flat counter shows a stalled class, and
failures log class/batch without row data. First run on a big old database starts oldest and commits one
small batch per class; defaults remove at most 1,000 rows/class/minute (~17 h for 1M rows). Autovacuum
reuses dead space but generally does not shrink files (VACUUM FULL or pg_repack is needed to return
disk); WAL, disk and autovacuum rise during catch-up. Operators may lower `interval_seconds` or raise `batch_size`, or use the
manual SQL with `enabled: false`; do not run both.

## Later

The age of withdrawal-ledger and announcement-ledger rows (and ended rules) needs its own design; v1 has
no ended-rule class, setting, status index or metric label. Legacy terminal rules with no `withdrawal_requests`
or `flowspec_announcements` row can be removed only manually. Ledger cleanup must then guard mitigation
`escalated_from_id`, event `outcome_mitigation_ids`, `observed_rules.live_mitigation_id` and every ledger reference.
