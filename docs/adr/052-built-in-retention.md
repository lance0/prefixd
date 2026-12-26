# ADR 052: Built-in retention for events, audit rows and ended rules

**Proposed, 2026-12-26. Design only.** The documented SQL procedure remains the
manual option until this is built.

## Context

`events`, `audit_log` and terminal `mitigations` grow without bound. The [Database Growth](../how-to/troubleshooting.md#database-growth) section gives one SQL transaction and
`VACUUM ANALYZE`, run by hand. It scans and deletes all old history in one long transaction: locks and
WAL scale with the backlog, an interrupted run keeps nothing, and no setting, worker or
metric shows whether it ran. It must keep working rules, pending withdrawals, referenced
events and pause review rows.

The manual guide deletes old completed `withdrawal_requests` rows. Built-in cleanup is
deliberately stricter: it never deletes **any** ledger row, pending or completed, so a
database cleaned only by built-in cleanup keeps more history than one cleaned by the manual
SQL; the guide is unchanged. `operations_incidents` and `observed_rules` already have
bounded cleanup (30 days, 100 and 1,000 rows per pass); this ADR does not replace them.

## Decision

### Settings and defaults

Add a hot-reloadable `retention` block. Each class accepts positive days or `keep` (never delete that
class). The top-level switch defaults to off.

```yaml
retention:
  enabled: false          # off by default
  events_days: 7          # other events
  outgoing_events_days: 90  # sent_pps IS NOT NULL ([ADR 050](050-outgoing-attacks.md))
  ended_rules_days: 7     # expired/withdrawn rules with no ledger link
  audit_days: keep        # audit evidence; keep unless configured
  batch_size: 1000
  interval_seconds: 60
```

**Off by default.** An upgrade must not irreversibly delete history an existing
deployment chose not to prune. When enabled, defaults match the documented ages and ADR 050.
`audit_days: keep` is default because audit rows record who changed protection and are read by rollback
comparison; deleting them is an explicit compliance/storage choice. `events_days: keep` or `ended_rules_days: keep` turns that
class off; a lower outgoing value follows ADR 050's privacy advice.

### Who runs it, limits and clock risk

Only the active controller runs retention, through the controller fence ([ADR 042](042-controller-fence.md)). A standby
runs no retention query. Each batch belongs to a fence turn; losing the fence stops starting
further batches, but cannot undo a batch whose COMMIT was already sent. A commit is never
cancelled mid-flight; retention holds no lifecycle mutex and changes no speaker. Each batch
sets short `lock_timeout` and `statement_timeout` (initial 1 s and 30 s): a timeout aborts before commit and the row is
retried later.

A pass runs about every `interval_seconds`, deleting at most one `batch_size` batch per configured class; a class
whose last batch was empty waits until its next age allows rows. Work is one short
transaction per batch, never one transaction for the backlog.

Age compares the database clock with timestamps written by the controller (or database). A
forward clock step can make newer rows look old; a backward step delays deletion. Reference
guards survive clock steps, configured days do not: hosts need synchronized clocks, and a
clock jump is a deletion risk to weigh before enabling.

### What a batch may delete

- **Events:** older than its class age (7 days, or 90 when `sent_pps` is not null), never referenced by a
  retained mitigation's `triggering_event_id`, `last_event_id` or `deferred_unban_event_id`, never in `signal_group_events`, never in an unban decision list, and
  never `paused` while its pause is in force or unknown. After deleting events, the batch removes
  only their `attack_ends` and `automation_paused_events` rows; signal groups stay.
- **Ended rules:** only `mitigations.status IN ('expired', 'withdrawn')` older than `ended_rules_days`, with no `withdrawal_requests` row at all, no `flowspec_announcements` row, and no other ledger
  reference. **Never delete** any `withdrawal_requests` row (pending or completed), any non-terminal mitigation (`pending`, `active`,
  `escalated`), any `flowspec_announcements` row, or a terminal mitigation linked to one; such linked rules stay forever.
- **Audit rows:** only older than `audit_days` when that class is not `keep`. Rows are independent; no foreign key
  points at them.

Candidates are locked with `FOR UPDATE SKIP LOCKED`; locked rows are skipped and retried later. After taking
those locks, the batch rechecks every guard in a fresh READ COMMITTED statement snapshot.
References without foreign keys (event links in mitigations, `signal_group_events`, `automation_paused_events`, and mitigation IDs in
event unban lists) must be serialized: a writer adding one takes `FOR KEY SHARE` on the referenced row
and does nothing if it is missing, so it cannot race the retention row lock. A DELETE still
takes a `ROW EXCLUSIVE` table lock and row locks for the statement; it blocks DDL and conflicting row
writes, not ordinary reads. The timeouts bound that wait; they do not make a batch quick.

### Batching, indexes and measurement

A batch uses a keyset cursor `(time, id)` and advances past every examined row, including skipped
ones, avoiding a first-run rescan of dead index entries. When a pass exhausts eligible rows
the cursor wraps to the oldest row for the next pass, retrying rows previously skipped or
newly old; a settings change or restart starts at the oldest row. `DELETE ... LIMIT` without a cursor and
full-table age scans are rejected for the rescan/guard cost.

The migration adds indexes: `events (ingested_at, event_id)`, `mitigations (updated_at, mitigation_id) WHERE status IN ('expired','withdrawn')`, `mitigations (triggering_event_id)`, `(last_event_id)`, partial `(deferred_unban_event_id)`, `signal_group_events (event_id)`, `automation_paused_events (event_id)`, and `audit_log (timestamp, audit_id)` (replacing
the single-column timestamp index if unused elsewhere).

**Measurement is a proxy, not the proposed strict query.** On 2026-12-26, in a
disposable PostgreSQL 18-alpine container with default settings, `synchronous_commit=on`, one client, under the
machine timing lock with `nice`/`taskset`: 1,000,000 synthetic rows each in `events`, `audit_log` and terminal
`mitigations`, plus 100,000 completed and 1,000 pending withdrawal requests, 1,000 announcements and
1,000 signal-group members. The measured ended-rule batch **deleted completed withdrawal requests and excluded only pending ones**, as the manual guide does; the
strict design (never delete any withdrawal request or linked rule) was not timed. One
1,000-row batch, including commit (baseline batches rolled back):

| Class | Before new indexes | 5 keyset batches, new indexes | Index build, 1M rows |
|---|---|---|---|
| Events with guards | 43.4 s | 115, 526, 318, 219, 220 ms; median 220 ms | 0.67 s |
| Rule proxy + completed request | 1.44 s | 133, 362, 269, 239, 196 ms; median 239 ms | 0.51-1.03 s per index |
| Audit | 2.1 s | 319, 3230, 1145, 1809, 1222 ms; median 1.22 s | 2.92 s |

These are observations on this machine, not upper bounds: disk sync, locks, database size
and concurrent load can make a batch much slower. Audit varied widely with filesystem sync.
Guard indexes are essential: without them one event batch full-scanned `mitigations` per candidate and
took 43 seconds.

### First run and visibility

On a big old database the first pass starts at the oldest rows and commits one small batch
per class. With defaults at most 1,000 rows per class per minute are removed; a
1,000,000-row class takes about 1,000 passes (~17 hours). Each transaction stays bounded by
the timeouts, not measured times, and a timeout retries later. Files do not shrink
immediately: autovacuum reclaims dead tuples afterward, so WAL, disk usage and autovacuum
activity rise. Operators can lower `interval_seconds` or raise `batch_size`, or run the manual SQL with `enabled: false`; do not
run both, and a manual `VACUUM ANALYZE` afterward is optional.

Expose `prefixd_retention_deleted_rows_total{class="events|outgoing_events|ended_rules|audit"}` and `prefixd_retention_last_success_timestamp_seconds{class}` (last committed batch). A stale timestamp or flat counter while enabled
shows a stalled class; failures log the class and batch number without row data.

## Consequences

- Old history is removed in small, restartable, fenced batches; ingest, withdrawals and
  speaker turns do not wait for a backlog transaction, though a batch takes table/row locks
  and a lost fence cannot undo an in-flight commit.
- Off by default. Audit history is never deleted unless configured. Built-in cleanup never
  deletes ledger rows: completed withdrawal requests, announcements and their terminal rules
  stay forever.
- New indexes add write cost and a one-time migration build (seconds per 1M rows here). Rows
  referenced by live rules, pending withdrawals, announcements, pauses or closed signal
  groups remain; cleaning them is a separate design.
- Design only: no settings, migration, worker, metric or docs change to `troubleshooting.md` ships until
  implemented.
