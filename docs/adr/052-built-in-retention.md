# ADR 052: Built-in retention for events, audit rows and ended rules

**Accepted, 2026-12-26. Design only.** The documented SQL procedure remains the
manual option until this is built.

## Context

`events`, `audit_log` and terminal `mitigations` grow without bound. The
[Database Growth](../how-to/troubleshooting.md#database-growth) section gives one
SQL transaction and `VACUUM ANALYZE`, run by hand. On a first run it scans and
deletes all old history in one long transaction: locks and WAL scale with the
whole backlog, an interrupted run keeps nothing, and no setting, worker or metric
exposes whether the operator ran it. It must also keep working rules, pending
withdrawals, events retained state references, and pause review rows.

`operations_incidents` and `observed_rules` already have their own bounded
cleanup (30 days, 100 and 1,000 rows per pass). This ADR does not replace them.

## Decision

### Settings and defaults

Add a hot-reloadable `retention` block. Each class accepts a positive number of
days or `keep` (never delete that class). The top-level switch defaults to off.

```yaml
retention:
  enabled: false          # off by default
  events_days: 7          # other events
  outgoing_events_days: 90  # sent_pps IS NOT NULL ([ADR 050](050-outgoing-attacks.md))
  ended_rules_days: 7     # expired/withdrawn rules and completed requests
  audit_days: keep        # audit is evidence; keep unless configured
  batch_size: 1000
  interval_seconds: 60
```

**Off by default.** An upgrade must not irreversibly delete history that an
existing deployment chose not to prune. When enabled, the day defaults match
the documented SQL and ADR 050. `audit_days: keep` is the default because audit
rows record who changed protection and are read by rollback comparison; deleting
them is an explicit compliance/storage choice. Setting `events_days: keep` or
`ended_rules_days: keep` turns that class off; a lower outgoing value follows
ADR 050's privacy advice.

### Who runs it

Only the active controller runs retention, through the controller fence
([ADR 042](042-controller-fence.md)). A standby runs no retention query. Each
batch belongs to a fence turn and checks its held epoch/`commit_held` at commit.
Losing the fence stops before the next batch. Retention holds no lifecycle mutex,
changes no speaker state, and never cancels an in-flight commit on timeout (only
stops further batches). A clock step, fence loss or restart cannot let an old
turn delete after another controller owns the speaker.

A pass runs about every `interval_seconds`, deleting at most one `batch_size`
batch per configured class. A worker skips a class whose last batch was empty
until its next age allows rows, and stops when disabled. Work is one short
transaction per batch, never one transaction for the backlog.

### What a batch may delete

- **Events:** a row older than its class age (7 days, or 90 when `sent_pps` is
  not null), never referenced by a retained mitigation's `triggering_event_id`,
  `last_event_id` or `deferred_unban_event_id`, never in `signal_group_events`,
  and never a `paused` event while its pause is still in force or unknown. A
  paused event may go only when linked to a pause that has ended. Events in a
  signal group are kept, as in the documented SQL. After deleting events, the
  same batch removes only their `attack_ends` and orphaned
  `automation_paused_events` rows.
- **Ended rules:** only `mitigations.status IN ('expired', 'withdrawn')` older
  than `ended_rules_days`, with no pending withdrawal request (`completed_at IS
  NULL`) and no `flowspec_announcements` row. Completed `withdrawal_requests`
  rows are deleted in the same transaction as
  their old terminal mitigation; pending withdrawal rows and any non-terminal
  mitigation (the rule/withdrawal ledger: `pending`, `active`, `escalated`) are
  never deleted. A completed request whose mitigation still has an announcement
  stays.
- **Audit rows:** only older than `audit_days` when that class is not `keep`.
  Rows are independent; no foreign key points at them.

Candidates are locked with `FOR UPDATE SKIP LOCKED`; a row held by an operator,
withdrawal, ban or speaker turn is skipped and retried on a later pass. Age uses
the database clock, as the documented SQL does; a forward clock step can make
rows eligible earlier, so configured days remain the safety limit. Every batch
rechecks all safety predicates inside its deleting statement, so a row becoming
live or referenced between candidate selection and delete is kept.

### Batching, indexes and measurement

A batch uses a keyset cursor `(time, id)` and advances past every examined row,
including skipped/deleted rows, so a first run does not rescan dead index entries
from its own earlier batches. The cursor is in memory: a restart starts from the
oldest eligible row; referenced rows are rechecked cheaply by index. `DELETE
... LIMIT` without a cursor is rejected because the first run degrades as rows
are removed, and a full-table age scan is rejected because the guards and sort
repeat for every batch.

The implementing migration adds indexes: `events (ingested_at, event_id)`,
`mitigations (updated_at, mitigation_id) WHERE status IN ('expired','withdrawn')`,
`mitigations (triggering_event_id)`, `(last_event_id)`, partial
`(deferred_unban_event_id)`, `signal_group_events (event_id)`,
`automation_paused_events (event_id)`, and `audit_log (timestamp, audit_id)`
(replacing the single-column timestamp index if unused elsewhere).

Measured on 2026-12-26: disposable PostgreSQL 18-alpine container, default
server settings and `synchronous_commit=on` on the workstation's container
filesystem, one client, under the machine timing lock with `nice`/`taskset`;
1,000,000 synthetic rows in `events`, `audit_log` and terminal `mitigations`,
plus 100,000 completed and 1,000 pending withdrawal requests, 1,000
announcements and 1,000 signal-group members. One 1,000-row batch, including
its commit (baseline batches were rolled back):

| Class | One batch before new indexes | 5 keyset batches with new indexes | Index build on 1M rows |
|---|---|---|---|
| Events (with guards) | 43.4 s | 115, 526, 318, 219, 220 ms; median 220 ms | 0.67 s |
| Ended rule + completed request | 1.44 s | 133, 362, 269, 239, 196 ms; median 239 ms | 0.51-1.03 s per guard/age index |
| Audit row | 2.1 s | 319, 3230, 1145, 1809, 1222 ms; median 1.22 s | 2.92 s |

The audit figures vary with filesystem sync; every batch stayed bounded and no
batch held a table lock. The guard indexes are essential: without them one
event batch full-scanned `mitigations` for every candidate and took 43 seconds.

### First run and visibility

On a big old database the first pass starts at the oldest rows and commits one
small batch per class. With defaults at most 1,000 rows per class per minute are
removed; a 1,000,000-row class takes ~1,000 passes (~17 hours), each transaction
only the measured 0.1-3 seconds. Files do not shrink immediately: autovacuum
reclaims dead tuples afterward, so WAL, disk usage and autovacuum activity rise
during catch-up. Operators can lower `interval_seconds` or raise `batch_size` for
a one-off catch-up, or run the documented SQL with `enabled: false`; a manual
`VACUUM ANALYZE` afterward is optional. Do not run both at once.

Expose `prefixd_retention_deleted_rows_total{class="events|outgoing_events|ended_rules|audit"}`
and `prefixd_retention_last_success_timestamp_seconds{class}` (last committed
batch). A stale timestamp or a flat counter while enabled shows a stalled
class; failures are logged with the class and batch number without row data.

## Consequences

- Old history is removed in small, restartable, fenced batches; ingest,
  withdrawals and speaker turns never wait for a backlog transaction.
- Off by default: existing installations keep their data until the operator
  opts in. Audit history is never deleted unless configured; completed
  withdrawal rows disappear only with their old terminal rule.
- The new indexes add write cost and a one-time migration build (seconds per 1M
  rows here). Rows referenced by a live rule, pending withdrawal, announcement,
  pause or closed signal group remain indefinitely; those need separate designs.
- This is a design only: no settings, migration, worker, metric or docs change
  to `troubleshooting.md` ships until implemented.
